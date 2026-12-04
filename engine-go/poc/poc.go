// Package poc：YAML 化 POC 模板引擎（nuclei 风格子集），移植 src/modules/poc_engine.py。
// 首个第三方依赖 gopkg.in/yaml.v3（go.mod 已引入）。
package poc

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strings"
	"time"

	"gopkg.in/yaml.v3"

	"github.com/Kur1sulab/diting/engine-go/netutil"
)

// pocUA 对齐 poc_engine.py:27。
const pocUA = "diting/1.0 (+authorized-testing-only)"

// Matcher 单条匹配器：status（状态码列表）| contains（响应体关键字列表）。
type Matcher struct {
	Type   string   `yaml:"type" json:"type"`
	Status []int    `yaml:"status" json:"status,omitempty"`
	Words  []string `yaml:"words" json:"words,omitempty"`
}

// Request 单个请求定义。
type Request struct {
	Method    string            `yaml:"method"`
	Path      string            `yaml:"path"`
	Headers   map[string]string `yaml:"headers"`
	Body      *string           `yaml:"body"` // nil=未写（GET 语义）；&""=显式空串（urllib b""→POST）
	Matchers  []Matcher         `yaml:"matchers"`
	Condition string            `yaml:"condition"`
	// AllowMutating 写方法声明（只读硬化的第一道开关，默认 false）：
	// 仅当本字段为 true 且 CLI 带 --allow-mutating 时，非安全方法才会执行。
	AllowMutating bool `yaml:"allow_mutating" json:"allow_mutating,omitempty"`
}

// Template POC 模板。
type Template struct {
	ID   string `yaml:"id"`
	Info struct {
		Name     string `yaml:"name"`
		Severity string `yaml:"severity"`
	} `yaml:"info"`
	Requests []Request `yaml:"requests"`
}

// MatchOne 对齐 poc_engine.py:30-36：
// status → status ∈ matcher.status；contains → 任一关键字 lower 包含；其余 false。
func MatchOne(m Matcher, status int, body string) bool {
	switch m.Type {
	case "status":
		for _, s := range m.Status {
			if s == status {
				return true
			}
		}
		return false
	case "contains":
		low := strings.ToLower(body)
		for _, kw := range m.Words {
			if strings.Contains(low, strings.ToLower(kw)) {
				return true
			}
		}
		return false
	}
	return false
}

// Match 对齐 poc_engine.py:39-43：matchers 空 → false；condition 默认 or。
func Match(matchers []Matcher, status int, body, condition string) bool {
	if len(matchers) == 0 {
		return false
	}
	results := make([]bool, len(matchers))
	for i, m := range matchers {
		results[i] = MatchOne(m, status, body)
	}
	if condition == "and" {
		for _, r := range results {
			if !r {
				return false
			}
		}
		return true
	}
	for _, r := range results {
		if r {
			return true
		}
	}
	return false
}

// ── 只读硬化：POC 执行方法白名单 ────────────────────────────────────────
// 2026-11-30 评审：此前模板可写任意 Method + Body，一条 POST 就改变目标状态，
// 与产品硬约束「引擎只读：只观测取证」冲突。现行口径：默认只放行只读方法；
// 写方法必须由模板 allow_mutating: true 与 CLI --allow-mutating 双开关显式放行。

// safeMethods 只读安全方法集合：语义上不改变服务器状态。
var safeMethods = map[string]bool{
	"GET":     true,
	"HEAD":    true,
	"OPTIONS": true,
}

// Options POC 执行选项。零值 = 严格只读。
type Options struct {
	// AllowMutating 对应 CLI --allow-mutating（默认 false）。它与模板中
	// 对应请求的 allow_mutating: true 同时为真，才放行 POST/PUT/PATCH/DELETE
	// 等写方法——单开任何一侧都不行。
	AllowMutating bool
}

// NormalizeMethod 归一化方法名：去首尾空白、转大写；空值按 GET
// （沿用旧行为：模板不写 method 即 GET 语义）。
func NormalizeMethod(method string) string {
	return strings.ToUpper(orDefault(strings.TrimSpace(method), "GET"))
}

// IsSafeMethod 报告 method 是否属于只读安全集合 {GET, HEAD, OPTIONS}。
func IsSafeMethod(method string) bool {
	return safeMethods[NormalizeMethod(method)]
}

// CheckMethod 校验一条 POC 请求的方法是否允许执行。
// 安全方法直接放行；写方法（含未知方法）默认拒绝，错误信息带方法名与修法：
// 模板 allow_mutating: true 且 CLI --allow-mutating，两者缺一不可。
func CheckMethod(method string, pocAllowMutating, cliAllowMutating bool) error {
	m := NormalizeMethod(method)
	if safeMethods[m] || (pocAllowMutating && cliAllowMutating) {
		return nil
	}
	if !pocAllowMutating && cliAllowMutating {
		return fmt.Errorf("POC 声明了写方法 %s，CLI 已放行但模板未声明；请在模板该请求加 allow_mutating: true（双开关缺一不可）", m)
	}
	if pocAllowMutating { // 模板已声明，CLI 未放行
		return fmt.Errorf("POC 声明了写方法 %s 且模板已 allow_mutating: true，但 CLI 未加 --allow-mutating，仍按只读拒绝执行；如需执行请在命令行加 --allow-mutating", m)
	}
	return fmt.Errorf("POC 声明了写方法 %s，默认只读拒绝执行；如确需执行，请在模板该请求加 allow_mutating: true，并在 CLI 加 --allow-mutating 同时放行", m)
}

// CheckTemplate 在发任何请求之前逐条校验模板方法：任一请求被拒即整份模板
// 不执行（零请求落地），错误带 requests[i] 定位。
func CheckTemplate(tpl *Template, opt Options) error {
	for i, req := range tpl.Requests {
		if err := CheckMethod(req.Method, req.AllowMutating, opt.AllowMutating); err != nil {
			return fmt.Errorf("requests[%d]: %w", i, err)
		}
	}
	return nil
}

// RunPOC 执行模板（严格只读：写方法一律拒绝），返回 hitAny。
func RunPOC(target, pocFile string) bool {
	return RunPOCContext(context.Background(), target, pocFile)
}

// RunWithOptions 是 CLI 用的便捷入口：无取消需求，带执行选项。
func RunWithOptions(target, pocFile string, opt Options) (bool, error) {
	return RunPOCContextOpt(context.Background(), target, pocFile, opt)
}

// RunPOCContext 是 RunPOC 的取消变体（第一步「取消能力注入」①）：请求循环
// 逐条设检查点、请求过 FetchOpt.Ctx 咽喉——取消立即收敛返回已累计 hitAny。
// 旧签名委托 Options 版（零值 = 严格只读）。
func RunPOCContext(ctx context.Context, target, pocFile string) bool {
	hit, err := RunPOCContextOpt(ctx, target, pocFile, Options{})
	if err != nil {
		fmt.Printf("[!] %v\n", err)
	}
	return hit
}

// RunPOCContextOpt 是真正干活入口：读模板 → 解析 → 方法白名单预检 → 逐请求执行。
// 返回 hitAny 与错误；错误不在此打印，由调用方决定措辞与退出码。
func RunPOCContextOpt(ctx context.Context, target, pocFile string, opt Options) (bool, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return false, errors.New("POC 执行已取消")
	}
	raw, err := os.ReadFile(pocFile)
	if err != nil {
		return false, fmt.Errorf("模板读取失败: %w（检查 -p 指向的 YAML 是否存在且可读）", err)
	}
	var tpl Template
	if err := yaml.Unmarshal(raw, &tpl); err != nil {
		return false, fmt.Errorf("模板解析失败: %w（检查 YAML 缩进与字段名；allow_mutating 须为 true/false）", err)
	}
	// 只读硬化：先全量预检，被拒的模板一个包都不发。
	if err := CheckTemplate(&tpl, opt); err != nil {
		return false, err
	}
	fmt.Printf("[*] 执行 POC: %s (%s, severity=%s)\n", tpl.ID, tpl.Info.Name, orDefault(tpl.Info.Severity, "info"))
	hitAny := false
	for _, req := range tpl.Requests {
		if err := ctx.Err(); err != nil { // 逐请求检查点（第一步①）
			fmt.Println("[!] POC 执行已取消，停止剩余请求")
			return hitAny, nil
		}
		url := strings.TrimRight(target, "/") + orDefault(req.Path, "/")
		method := NormalizeMethod(req.Method)
		headers := map[string]string{"User-Agent": pocUA}
		for k, v := range req.Headers { // {**_UA, **req.headers}
			headers[k] = v
		}
		var data []byte
		if req.Body != nil {
			data = []byte(*req.Body) // Python: str(含空串)→.encode()=b""非 None→POST；None→GET
		}
		r := netutil.Fetch(url, netutil.FetchOpt{
			Timeout: 10 * time.Second, Method: method, Headers: headers, Data: data, Follow: true,
			HopCheck: netutil.HopPolicy(url), // fix2 P1：逐跳校验
			Ctx:      ctx,                    // 取消咽喉（第一步①）
		})
		if r.Status == 0 { // Python status is None → 请求异常
			fmt.Printf("[!] 请求异常 %s: %s\n", url, r.Err)
			continue
		}
		if Match(req.Matchers, r.Status, r.Body, orDefault(req.Condition, "or")) {
			hitAny = true
			fmt.Printf("[+] 命中! %s (HTTP %d)\n", url, r.Status)
			line, _ := json.Marshal(map[string]any{"poc": tpl.ID, "url": url, "status": r.Status})
			fmt.Println(string(line))
		} else {
			fmt.Printf("[-] 未命中 %s (HTTP %d)\n", url, r.Status)
		}
	}
	return hitAny, nil
}

func orDefault(s, def string) string {
	if s != "" {
		return s
	}
	return def
}
