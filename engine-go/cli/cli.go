// Package cli：diting 的全部 CLI 逻辑（子命令分发表与公共小工具）。
// 从根 main.go 拆出，供两个薄入口共用：
//   - cmd/diting/main.go（标准布局入口，go build ./cmd/diting）
//   - 根 main.go（兼容旧验收命令 go build -o diting.exe .）
package cli

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"net"
	"os"
	"runtime"
	"strings"
	"time"

	"github.com/Kur1sulab/diting/engine-go/apiunauth"
	"github.com/Kur1sulab/diting/engine-go/baseline"
	"github.com/Kur1sulab/diting/engine-go/fingerprint"
	"github.com/Kur1sulab/diting/engine-go/netutil"
	"github.com/Kur1sulab/diting/engine-go/patchdiff"
	"github.com/Kur1sulab/diting/engine-go/paths"
	"github.com/Kur1sulab/diting/engine-go/poc"
	"github.com/Kur1sulab/diting/engine-go/report"
	"github.com/Kur1sulab/diting/engine-go/subdomain"
)

const helpText = `diting — 资产测绘引擎（Go 单文件内核，仅限授权测试）

用法（DOMAIN 或 IP 都吃，工具自动识别）:
  diting all -t example.com             # 一键全流程（IP/域名自动分支，10 步）
  diting intel -d example.com           # 多源情报总入口（空间测绘+被动源+备案+WHOIS）
  diting subdomain -d example.com [--verify]
  diting verify -d example.com [-w 8]
  diting asset -d example.com           # 资产测绘（多源，见 diting providers）
  diting providers                      # 列出全部数据源与凭据状态
  diting reverse -i 203.0.113.7         # IP 反查域名（hackertarget + rapiddns）
  diting icp -d example.com             # ICP 备案（apihz → 工信部 → beianx 多源链）
  diting whois -d example.com           # 域名注册信息（RDAP，免 key）
  diting ipinfo -i 1.1.1.1              # IP 归属 / ISP / ASN
  diting api -u https://example.com     # API 文档暴露/未授权（含取证模式）
  diting jsintel -u https://example.com # 外链 JS 情报（≤6 并发/≤2MB，只 GET）
  diting portscan -t 203.0.113.7        # 端口扫描（常用端口表，并发 ≤32）
  diting fingerprint -u https://example.com
  diting paths -u https://example.com   # 敏感路径探测（软 404 基线过滤）
  diting baseline -d example.com [--checks secheaders,webfiles]  # 暴露面基线 8 检查
  diting mailauth -d example.com        # 邮件认证体检：DMARC/SPF include 链+lookup 计数/
                                         # DKIM 常见选择器/BIMI（纯 DNS TXT，只读）
  diting poc -t https://example.com -p pocs/example.yaml  # YAML POC 引擎（默认只读 GET/HEAD/OPTIONS；
                                         # 写方法需模板 allow_mutating + --allow-mutating 双放行）
  diting patchdiff -r /path/to/repo [--commit SHA|--range A..B] [--limit N] [--emit-rule f.yaml]
                                         # 补丁差分 → 变种狩猎（本地 git 仓库，零外联）
  diting report -t example.com          # 资产档案 + 证据包
  diting typosquat -d example.com       # 域名汇洞：品牌仿冒域候选 + DNS 判活 + 增量台账
                                         # （第三方抢注前预警；--recheck 定期重查）
  diting export --format kara-scope --ledger <path> --output <path> [--generated-at RFC3339]
                                         # 只读导出账本 → kara.asset-scope/v1 JSON（不写账本）
  diting version                        # 版本与构建平台自省（不发请求/不写产物）
  diting -v | --version                 # 同上，全局形态（等价 version 子命令）

数据源（diting providers 看实时状态；凭据走环境变量或 ~/.diting/keys.env）:
  需 key : fofa(FOFA_KEY) hunter(HUNTER_KEY) quake(QUAKE_TOKEN) zoomeye(ZOOMEYE_KEY)
           shodan(SHODAN_KEY) censys(CENSYS_TOKEN) netlas(NETLAS_KEY) zerozone(ZEROZONE_KEY)
  免 key : crtsh certspotter hackertarget rapiddns urlscan subdomaincenter（默认启用）
  备案   : apihz(APIHZ_ID/APIHZ_KEY，或 icp --demo 用官方公开示例凭据) / 工信部官方 / beianx
  归属   : ip-api.com（免 key，45 次/分）；注册信息走 RDAP（免 key）

全局参数: --progress-file <path> | -h/--help | -v/--version（须位于子命令之前）
`

// Version 版本号，由构建时 ldflags 注入：
//
//	go build -ldflags "-X github.com/Kur1sulab/diting/engine-go/cli.Version=v3.0.0"
//
// 未注入时保持 "dev"——本地 `go run` 与 `go build` 都不该伪装成正式版。
// 存在的理由很实在：装了二进制却无法自证版本，报障时只能靠猜。
var Version = "dev"

// printVersion 版本自省输出。`version` 子命令与全局 -v/--version 共用，
// 保证两种入口的字符串逐字一致（否则脚本解析版本要写两条正则）。
func printVersion() {
	fmt.Printf("diting %s (%s %s/%s)\n", Version, runtime.Version(), runtime.GOOS, runtime.GOARCH)
}

// knownCmds 合法子命令集合（argparse 在解析阶段即拒绝未知子命令，进度事件
// 不发——故 Run 只对集合内子命令包事件流）。与 diting.py:164-187 的子解析器
// 一一对应；llm 槽位已随终修轮公开面清理删除（产品铁律：纯本地无 AI——
// 原占位「llm 已弃用」提示一并退役，输 unknown 走 argparse 同款 exit 2）。
var knownCmds = map[string]bool{
	"all": true, "subdomain": true, "verify": true, "asset": true, "reverse": true,
	"icp": true, "api": true, "fingerprint": true, "paths": true, "jsintel": true,
	"portscan": true, "poc": true, "patchdiff": true, "report": true,
	"baseline":  true,                                                   // 域名暴露面基线（report §5.9；桌面第二子进程，非 Python diting.py 对齐项）
	"typosquat": true,                                                   // 域名汇洞（cli/typosquat_cmd.go；品牌仿冒域监控，Go 侧独有）
	"mailauth":  true,                                                   // 邮件认证体检（cli/mailauth_cmd.go；DMARC/SPF/DKIM/BIMI，纯 DNS）
	"intel":     true, "providers": true, "whois": true, "ipinfo": true, // 多源情报面（cli/intel_cmds.go）
	"export":  true, // 只读账本导出（kara.asset-scope/v1；实现由 serve 包通过钩子注册）
	"version": true, // 版本自省（Go 侧独有，Python diting.py 无对应子命令）
}

// envPrefix / legacyEnvPrefix 是产品环境变量的前缀。改名（八咫 yata → 谛听 diting）时
// 前缀一起换了，但用户机器上的 ~/.zshrc、systemd unit、CI 里还写着旧前缀。
const (
	envPrefix       = "DITING_"
	legacyEnvPrefix = "YATA_" // 旧名，仅为兼容保留；新代码一律不要再用
)

// BridgeLegacyEnv 把改名前的 YATA_* 补位到 DITING_*。
//
// 为什么需要：环境变量名是产品名的一部分，改名后静默失效是最难查的一类 bug——
// 用户还 export 着 YATA_KEYS_FILE，程序不报错、只是"凭据读不到"，排查会一路
// 跑到网络和密钥上去。只在新名未设置时补位，绝不覆盖显式配置。
func BridgeLegacyEnv() {
	for _, kv := range os.Environ() {
		k, v, ok := strings.Cut(kv, "=")
		if !ok || v == "" || !strings.HasPrefix(k, legacyEnvPrefix) {
			continue
		}
		now := envPrefix + strings.TrimPrefix(k, legacyEnvPrefix)
		if os.Getenv(now) == "" {
			os.Setenv(now, v)
		}
	}
}

// Run 处理全局参数与子命令（args 不含程序名），返回进程退出码。
// 14 个子命令与 Python diting.py:137-212 一一对齐；本轮（c1）真实现
// subdomain / verify / fingerprint，其余注册占位并 exit 2（防静默走错分支）；
// llm 按铁律不移植（终修轮起连弃用占位槽位一并删除，见 knownCmds）。
//
// fix1（审计 medium#4）：补齐 --progress-file 全局参数层——桌面壳
// desktop-go/internal/engine/runner.go 以「--progress-file 在子命令之前」为契约
// 驱动进度状态机，事件键序与 diting.py:31-62 逐项对齐（见 progress.go）。
func Run(args []string) int {
	BridgeLegacyEnv()
	if len(args) < 1 {
		fmt.Print(helpText)
		return 1
	}
	rest, code := applyProgressFile(args)
	if rest == nil {
		if code == -1 { // -h/--help/help：等价 argparse 阶段退出，不发事件
			fmt.Print(helpText)
			return 0
		}
		if code == -2 { // -v/--version：同属解析阶段退出，只读自省，不建目录/不发请求/不写产物
			printVersion()
			return 0
		}
		return code
	}
	if progressFile == "" {
		// 对齐 diting.py:191：CLI 参数缺省时回退环境变量 RECON_PROGRESS_FILE
		progressFile = os.Getenv("RECON_PROGRESS_FILE")
	}
	cmd := rest[0]
	// fix3（audit low#6）：argparse 无 help 子命令——`diting.py help` 是未知
	// 选择，解析阶段 exit 2（不发事件）；-h/--help 全局帮助仍 exit 0
	if !knownCmds[cmd] {
		// 对齐 argparse：未知子命令在解析阶段 exit 2，事件流不启动
		fmt.Printf("[*] 未知子命令: %q\n\n", cmd)
		fmt.Print(helpText)
		return 2
	}
	emit("pipeline_start", "pipeline", cmd)
	if cmd != "all" {
		emit("start", cmd, "")
	}
	code = dispatch(cmd, rest[1:])
	switch {
	case cmd == "all": // diting.py:250-256：all 无模块级收尾事件
		if code == 0 {
			emit("pipeline_end", "pipeline", "done")
		} else {
			emit("pipeline_end", "pipeline", "fail")
		}
	case code == 0:
		emit("done", cmd, "")
		emit("pipeline_end", "pipeline", "done")
	default:
		emit("fail", cmd, fmt.Sprintf("exit %d", code))
		emit("pipeline_end", "pipeline", "fail")
	}
	return code
}

// KaraScopeFileExporter 由 serve 包注册（serve.go 的 init）。账本读取
// （loadLedger）与导出投影（ExportKaraScope）都只存在于 serve，而 serve
// 已经 import cli 取共用工具（版本号/目录名），cli 再 import serve 会成环。
// 标准入口 cmd/diting 同时链接 cli 与 serve（`diting serve` 也走该入口），
// 因此真实发布二进制里这个钩子必然已注册。
var KaraScopeFileExporter func(ledgerPath, root, outputPath string, generatedAt time.Time) error

// runExport 实现 `diting export`：只读账本 → 资产范围 JSON。
//
//	diting export --format kara-scope --ledger PATH --output PATH [--generated-at RFC3339]
func runExport(rest []string) int {
	fs := newFlagSet()
	format := fs.String("format", "", "导出格式（目前仅 kara-scope）")
	ledgerPath := fs.String("ledger", "", "账本文件路径（只读）")
	outputPath := fs.String("output", "", "输出 JSON 路径（原子写，拒绝 symlink/hardlink/目录）")
	generatedAt := fs.String("generated-at", "", "RFC3339 生成时间（缺省为当前 UTC 时间）")
	usage := "export --format kara-scope --ledger <path> --output <path> [--generated-at RFC3339]"
	if c := parseOrUsage(fs, rest, "export", usage); c != -1 {
		return c
	}
	if *format != "kara-scope" {
		fmt.Printf("[!] --format 仅支持 kara-scope（实得 %q）\n  用法: diting %s\n", *format, usage)
		return 2
	}
	if strings.TrimSpace(*ledgerPath) == "" || strings.TrimSpace(*outputPath) == "" {
		return missingArgs("export", usage)
	}
	ts := time.Now().UTC()
	if raw := strings.TrimSpace(*generatedAt); raw != "" {
		parsed, err := time.Parse(time.RFC3339, raw)
		if err != nil {
			fmt.Printf("[!] --generated-at 需要 RFC3339 时间: %v\n", err)
			return 2
		}
		if parsed.IsZero() {
			fmt.Println("[!] --generated-at 不能是零时间")
			return 2
		}
		ts = parsed.UTC()
	}
	if KaraScopeFileExporter == nil {
		fmt.Println("[!] export 未接线：当前二进制未链接 serve 包（请使用 cmd/diting 标准入口构建，与 diting serve 同入口）")
		return 1
	}
	if err := KaraScopeFileExporter(strings.TrimSpace(*ledgerPath), "", strings.TrimSpace(*outputPath), ts); err != nil {
		fmt.Printf("[!] export 失败: %v\n", err)
		return 1
	}
	fmt.Printf("[*] 已导出 kara.asset-scope/v1 → %s\n", strings.TrimSpace(*outputPath))
	return 0
}

func dispatch(cmd string, rest []string) int {
	switch cmd {
	case "subdomain":
		fs := newFlagSet()
		domain := fs.String("d", "", "")
		domainAlias := fs.String("domain", "", "")
		verify := fs.Bool("verify", false, "枚举后做 DNS 存活验证")
		verifyHTTP := fs.Bool("verify-http", false, "对存活域名做 HTTP 探活（隐含 --verify）")
		workers := fs.Int("workers", 8, "验证并发数（上限 32）")
		timeout := fs.Duration("timeout", 3*time.Second, "DNS/HTTP 单次超时")
		if c := parseOrUsage(fs, rest, cmd, "subdomain -d <domain> [--verify] [--verify-http] [--workers 8] [--timeout 3s]"); c != -1 {
			return c
		}
		d := pickAliasLastWins(rest, map[string]*string{"-d": domain, "--domain": domainAlias})
		if d == "" {
			return missingArgs(cmd, "subdomain -d <domain> [--verify] [--verify-http]")
		}
		out, err := MakeOutdir(d)
		if err != nil {
			fmt.Printf("[!] 输出目录创建失败: %v\n", err)
			return 1 // 对齐 Python：os.makedirs 抛 OSError 未捕获 → exit 1
		}
		if _, err := subdomain.Run(d, out); err != nil {
			return 1 // fix3：写盘失败 → fail 事件 + exit 1（对齐 Python safe_write 抛错）
		}
		if *verify || *verifyHTTP {
			subdomain.RunVerifyContextTimeout(context.Background(), out, *workers, *verifyHTTP, *timeout)
		}
		return 0

	case "verify":
		fs := newFlagSet()
		domain := fs.String("d", "", "")
		domainAlias := fs.String("domain", "", "")
		workers := fs.Int("w", 8, "")
		workersAlias := fs.Int("workers", 8, "")
		if c := parseOrUsage(fs, rest, cmd, "verify -d <domain> [-w workers]"); c != -1 {
			return c
		}
		d := pickAliasLastWins(rest, map[string]*string{"-d": domain, "--domain": domainAlias})
		if d == "" {
			return missingArgs(cmd, "verify -d <domain> [-w workers]")
		}
		out, err := MakeOutdir(d)
		if err != nil {
			fmt.Printf("[!] 输出目录创建失败: %v\n", err)
			return 1
		}
		subdomain.RunVerify(out, pickIntAliasLastWins(rest, 8, map[string]*int{"-w": workers, "--workers": workersAlias}), true)
		return 0

	case "fingerprint":
		fs := newFlagSet()
		u := fs.String("u", "", "")
		uAlias := fs.String("url", "", "")
		if c := parseOrUsage(fs, rest, cmd, "fingerprint -u <url>"); c != -1 {
			return c
		}
		url := pickAliasLastWins(rest, map[string]*string{"-u": u, "--url": uAlias})
		if url == "" {
			return missingArgs(cmd, "fingerprint -u <url>")
		}
		out, err := MakeOutdir(url)
		if err != nil {
			fmt.Printf("[!] 输出目录创建失败: %v\n", err)
			return 1
		}
		fingerprint.RunFingerprint(url, out)
		return 0

	case "asset": // 多源资产测绘（FOFA/Hunter/Quake/ZoomEye/Shodan/Censys/Netlas/0.zone + 免 key 被动源）
		return runAssetMulti(rest)

	case "reverse": // IP 反查域名（多源：hackertarget + rapiddns；--legacy 用旧单源）
		return runReverseMulti(rest)

	case "icp": // ICP 备案（多源链：apihz → 工信部官方 → beianx 兜底）
		return runICPChain(rest)

	case "api": // diting.py:185-186：api -u/--url（含取证模式）
		fs := newFlagSet()
		u := fs.String("u", "", "")
		uAlias := fs.String("url", "", "")
		if c := parseOrUsage(fs, rest, cmd, "api -u <url>"); c != -1 {
			return c
		}
		url := pickAliasLastWins(rest, map[string]*string{"-u": u, "--url": uAlias})
		if url == "" {
			return missingArgs(cmd, "api -u <url>")
		}
		out, err := MakeOutdir(url)
		if err != nil {
			fmt.Printf("[!] 输出目录创建失败: %v\n", err)
			return 1
		}
		if _, err := apiunauth.RunAPI(url, out, true); err != nil {
			return 1 // fix3：写盘失败 → fail 事件 + exit 1
		}
		return 0

	case "paths": // diting.py:191-192：paths -u/--url（Go 侧补 --extra 补充字典，report §5.2）
		fs := newFlagSet()
		u := fs.String("u", "", "")
		uAlias := fs.String("url", "", "")
		extraFile := fs.String("extra", "", "补充字典文件（一行一路径，如 baseline webfiles 的 paths_extra.txt）")
		if c := parseOrUsage(fs, rest, cmd, "paths -u <url> [--extra <file>]"); c != -1 {
			return c
		}
		url := pickAliasLastWins(rest, map[string]*string{"-u": u, "--url": uAlias})
		if url == "" {
			return missingArgs(cmd, "paths -u <url> [--extra <file>]")
		}
		var extra []string
		if path := strings.TrimSpace(*extraFile); path != "" {
			b, rerr := os.ReadFile(path)
			if rerr != nil {
				fmt.Printf("[!] --extra 文件读取失败: %v\n", rerr)
				return 2
			}
			for _, ln := range strings.Split(string(b), "\n") {
				extra = append(extra, strings.TrimSpace(ln))
			}
		}
		out, err := MakeOutdir(url)
		if err != nil {
			fmt.Printf("[!] 输出目录创建失败: %v\n", err)
			return 1
		}
		if _, err := paths.RunPaths(url, out, extra...); err != nil {
			return 1 // fix3：写盘失败 → fail 事件 + exit 1
		}
		return 0

	case "poc": // diting.py:198-199：poc -t/--target -p/--poc
		fs := newFlagSet()
		target := fs.String("t", "", "")
		pocFile := fs.String("p", "", "")
		// 只读硬化第二道开关：默认 false，写方法必须显式放行。
		allowMutating := fs.Bool("allow-mutating", false, "放行 POC 写方法（POST/PUT/PATCH 等）；仍需模板内 allow_mutating: true 同时声明")
		usage := "poc -t <target> -p <poc> [--allow-mutating]"
		if c := parseOrUsage(fs, rest, cmd, usage); c != -1 {
			return c
		}
		if *target == "" || *pocFile == "" {
			return missingArgs(cmd, usage)
		}
		// diting.py 不以命中与否改变退出码；但模板被拒/读不出属于执行错误，返回 1。
		if _, err := poc.RunWithOptions(*target, *pocFile, poc.Options{AllowMutating: *allowMutating}); err != nil {
			fmt.Printf("[!] %v\n", err)
			return 1
		}
		return 0

	case "patchdiff": // diting.py:208-213 / 266-270：-r/--repo 必填，--commit/--range/--limit/--emit-rule
		fs := newFlagSet()
		repo := fs.String("r", "", "")
		repoAlias := fs.String("repo", "", "")
		commit := fs.String("commit", "", "只看某个提交")
		rng := fs.String("range", "", "提交区间，如 v1.2..v1.3")
		limit := fs.Int("limit", patchdiff.DefaultLimit, "最多分析多少个安全相关提交")
		emitRule := fs.String("emit-rule", "", "生成 semgrep 规则文件名（写入输出目录）")
		usage := "patchdiff -r <repo> [--commit <sha>] [--range <a..b>] [--limit N] [--emit-rule <file>]"
		if c := parseOrUsage(fs, rest, cmd, usage); c != -1 {
			return c
		}
		r := pickAliasLastWins(rest, map[string]*string{"-r": repo, "--repo": repoAlias})
		if r == "" {
			return missingArgs(cmd, usage)
		}
		// 产物目录与 Python 一致：out/patchdiff（diting.py:268 make_outdir("patchdiff")）
		out, err := MakeOutdir("patchdiff")
		if err != nil {
			fmt.Printf("[!] 输出目录创建失败: %v\n", err)
			return 1
		}
		if _, err := patchdiff.Run(patchdiff.Options{
			Repo: r, Commit: *commit, Range: *rng, Limit: *limit,
			Emit: *emitRule, Outdir: out,
			Logf: func(f string, a ...any) { fmt.Printf(f, a...) },
		}); err != nil {
			// 与 Python 的偏差（有意）：Python 侧 run_patchdiff 返回 ok=False 但
			// CLI 不看返回值仍 exit 0；Go 按 fix3 口径 fail 事件 + exit 1，
			// 免得脚本把「不是 git 仓库」当成功继续往下跑。
			fmt.Printf("[!] patchdiff: %v\n", err)
			return 1
		}
		return 0

	case "report": // diting.py:204-206：report -t/--target -d/--domain（dest=target）
		fs := newFlagSet()
		target := fs.String("t", "", "")
		targetAlias := fs.String("target", "", "")
		domainAlias := fs.String("d", "", "")
		if c := parseOrUsage(fs, rest, cmd, "report -t <target>"); c != -1 {
			return c
		}
		t := pickAliasLastWins(rest, map[string]*string{"-t": target, "--target": targetAlias, "-d": domainAlias})
		if t == "" {
			return missingArgs(cmd, "report -t <target>")
		}
		out, err := MakeOutdir(t)
		if err != nil {
			fmt.Printf("[!] 输出目录创建失败: %v\n", err)
			return 1
		}
		if report.RunReport(out, t) == "" {
			return 1 // fix3：report.md 写盘失败（RunReport 以 "" 标记）→ fail 事件 + exit 1
		}
		return 0

	case "baseline": // report §5.9：域名暴露面基线 8 检查聚合（-d 必填 + 形状校验 + --checks 过滤）
		fs := newFlagSet()
		domain := fs.String("d", "", "")
		domainAlias := fs.String("domain", "", "")
		u := fs.String("u", "", "")
		uAlias := fs.String("url", "", "")
		checks := fs.String("checks", "", "逗号分隔检查名过滤（默认全跑 8 项）")
		if c := parseOrUsage(fs, rest, cmd, "baseline -d <domain> [-u <url>] [--checks secheaders,webfiles]"); c != -1 {
			return c
		}
		d := pickAliasLastWins(rest, map[string]*string{"-d": domain, "--domain": domainAlias})
		if d == "" {
			return missingArgs(cmd, "baseline -d <domain> [-u <url>] [--checks secheaders,webfiles]")
		}
		// 域名形状校验（与 icp 同闸，注入/路径形态入口拒绝）
		if bad, why := invalidDomainShape(d); bad {
			fmt.Printf("[!] 非法域名（%s）: %q\n", why, d)
			return 2
		}
		// --checks 归一化在 MakeOutdir/PickBase 之前（未知检查名 exit 2，零网络副作用）
		checkNames := []string(nil)
		if strings.TrimSpace(*checks) != "" {
			var err error
			checkNames, err = baseline.NormalizeChecks(strings.Split(*checks, ","))
			if err != nil {
				fmt.Printf("[!] %v\n", err)
				return 2
			}
		}
		out, err := MakeOutdir(d)
		if err != nil {
			fmt.Printf("[!] 输出目录创建失败: %v\n", err)
			return 1
		}
		// -u 缺省：HTTP 类检查入口从域名推导（PickBase 探测 https/http，
		// 全失败回退 https://<d>；桌面首版只传 -d 时走此分支）
		url := pickAliasLastWins(rest, map[string]*string{"-u": u, "--url": uAlias})
		if url == "" {
			url = PickBase(d)
		}
		if err := baseline.Run(baseline.Options{
			Domain: d, URL: url, Out: out, Checks: checkNames,
			AllowPrivate: true, // 桌面契约：授权内网目标放行（白名单由桌面线守）
			Emit:         emit,
			Logf:         func(f string, a ...any) { fmt.Printf(f, a...) },
		}); err != nil {
			fmt.Printf("[!] baseline: %v\n", err)
			return 1 // 聚合器自身错误（未知检查名兜底/outdir）→ fail + exit 1
		}
		return 0

	case "all": // diting.py:120-178：一键全流程（目标自动识别 IP/域名，两条分支）
		fs := newFlagSet()
		target := fs.String("t", "", "")
		targetAlias := fs.String("target", "", "")
		domainAlias := fs.String("d", "", "")
		domainAlias2 := fs.String("domain", "", "")
		if c := parseOrUsage(fs, rest, cmd, "all -t <target>"); c != -1 {
			return c
		}
		t := pickAliasLastWins(rest, map[string]*string{
			"-t": target, "--target": targetAlias, "-d": domainAlias, "--domain": domainAlias2,
		})
		if t == "" {
			return missingArgs(cmd, "all -t <target>")
		}
		return runAll(t)

	case "jsintel", "portscan":
		// 第三轮升级：jsintel 门面在 cli/recon_cmds.go，portscan 门面
		// （dispatchPortscan）同文件，端口步骤接线在 cli/port_step.go。
		return dispatchRecon(cmd, rest)

	case "intel", "providers", "whois", "ipinfo":
		// 多源情报面：intel（全源聚合）/ providers（源与凭据状态）/
		// whois（RDAP 注册信息）/ ipinfo（归属 ASN）。实现在 cli/intel_cmds.go。
		return dispatchIntel(cmd, rest)

	case "typosquat":
		// 域名汇洞：品牌仿冒域监控（cli/typosquat_cmd.go）。
		// 引擎与测试都在 typosquat 包，CLI 只做参数与输出。
		return dispatchTyposquat(rest)

	case "mailauth":
		// 邮件认证体检：DMARC / SPF include 链 + RFC 7208 lookup 计数 /
		// DKIM 常见选择器 / BIMI（cli/mailauth_cmd.go）。纯 DNS TXT，只读。
		return runMailauth(rest)

	case "export":
		// 只读账本导出（kara.asset-scope/v1）。账本读取与导出实现都在
		// serve 包（loadLedger/ExportKaraScope）；serve 已 import cli，
		// 反向 import 会成环，所以由 serve.go 的 init 注册导出钩子。
		return runExport(rest)

	case "help", "-h", "--help":
		fmt.Print(helpText)
		return 0

	case "version":
		// 只读自省：不创建输出目录、不发网络请求、不写任何产物。
		printVersion()
		return 0

	default:
		fmt.Printf("[*] 未知子命令: %q\n\n", cmd)
		fmt.Print(helpText)
		return 2
	}
}

// ── 与 diting.py:30-63 对齐的公共小工具 ──

// IsIP 等价 diting.py:65-70 is_ip（ipaddress.ip_address 可解析即真）。
// fix1（审计 low#9）：不做 TrimSpace——Python ip_address(" 1.2.3.4 ") 判假，
// 此前 Go 侧 trim 后判真，属潜伏契约差异（c2 轮 all 实现时会生效）。
func IsIP(s string) bool { return net.ParseIP(s) != nil }

// outdirNameReplacer 目标 → 目录名清洗（fix1 P1，与 Python diting.py make_outdir
// 同步改，两引擎必须产出同名目录）：在原 :// 、/ 、: 基础上补齐
// 反斜杠（Windows 路径分隔符，防 ..\.. 逃逸出 out/）与 Windows 非法字符
// ? & = " < > | *（此前 query 原样进目录名：Windows 直接 mkdir 语法错误，
// Linux 则把含潜在 api_key 的完整 query 持久化进文件系统路径）。
var outdirNameReplacer = strings.NewReplacer(
	"://", "_", "/", "_", "\\", "_", ":", "_",
	"?", "_", "&", "_", "=", "_", `"`, "_",
	"<", "_", ">", "_", "|", "_", "*", "_",
)

// OutdirName 目标 → 产物目录名的纯清洗函数（第一步 C 项拆出，不含 mkdir）：
// 供桌面直调拼绝对产物目录，维持 Python diting.py make_outdir / engine-go
// MakeOutdir / desktop evidence.go outDirFor 三方同名契约。清洗规则与
// MakeOutdir 逐字一致（同一实现，不得漂移）。
func OutdirName(target string) string {
	name := outdirNameReplacer.Replace(target)
	name = strings.Trim(name, ". ")
	if name == "" || name == ".." {
		name = "unknown"
	}
	// fix2 P3：Windows 保留设备名主干（con/nul/aux/com1-9/lpt1-9）与
	// SafeFilename 同规则补 _——实测 `report -t CON` 会在本机建出 out\CON，
	// 与文件层加固不一致。Python make_outdir / desktop outDirFor 同步。
	return netutil.DefuseWindowsReservedStem(name)
}

// MakeOutdir 等价 diting.py:73-76：out/<target 清洗>。
// fix1（审计 medium#2 / low#6）：
//   - 清洗后剔首尾点号与空格；结果为空或 ".."（纯穿越锚）回 "unknown"——
//     此前 "..\..\x" 换 \ 后仍可能残留 ".." 组件，os.MkdirAll 在 out/ 之外
//     创建目录（实测逃逸两级）；
//   - MkdirAll 失败上抛给调用方（CLI 打印后 exit 1），对齐 Python os.makedirs
//     抛 OSError 未捕获 → exit 1 的退出码契约；不再吞错继续走完流程。
//
// 第一步 C 项：目录名清洗拆为导出纯函数 OutdirName（见上），本函数只管落盘。
func MakeOutdir(target string) (string, error) {
	out := "out" + string(os.PathSeparator) + OutdirName(target)
	if err := os.MkdirAll(out, 0o755); err != nil {
		return out, err
	}
	return out, nil
}

// PickBase 等价 diting.py:44-63：优先 https，status<500 即用，失败退 http。
// 授权测试允许内网目标，故显式 allowPrivate=true 放行私网（c2 轮 all 命令使用）。
// fix1 P1：Follow 模式逐跳复验重定向落点（与入口同策略），与 RunFingerprint 一致。
func PickBase(host string) string {
	for _, scheme := range []string{"https", "http"} {
		url := scheme + "://" + host
		checked, err := netutil.CheckHTTPURL(url, true)
		if err != nil {
			continue
		}
		r := netutil.Fetch(checked, netutil.FetchOpt{Timeout: 10 * time.Second, Follow: true,
			HopCheck: netutil.HopPolicy(checked)})
		if r.OK && r.Status > 0 && r.Status < 500 {
			return checked
		}
	}
	return "https://" + host
}

// ── flag 辅助 ──

func newFlagSet() *flag.FlagSet {
	fs := flag.NewFlagSet("", flag.ContinueOnError)
	fs.SetOutput(discard{})
	return fs
}

type discard struct{}

func (discard) Write(p []byte) (int, error) { return len(p), nil }

func parseOrUsage(fs *flag.FlagSet, args []string, cmd, usage string) int {
	err := fs.Parse(args)
	if err == nil {
		return -1
	}
	if errors.Is(err, flag.ErrHelp) {
		// fix3（audit low#6）：子命令内 -h/--help 对齐 argparse——打印本命令
		// 用法后 exit 0（此前 flag 包报参数错误 exit 2）
		fmt.Printf("用法: diting %s\n", usage)
		fs.PrintDefaults()
		return 0
	}
	fmt.Printf("[!] 参数错误: %v\n  用法: diting %s\n", err, usage)
	return 2
}

func missingArgs(cmd, usage string) int {
	fmt.Printf("[!] 缺少必填参数（subcommand=%s）\n  用法: diting %s\n", cmd, usage)
	return 2
}

// pickAliasLastWins 重复旗标取「命令行中最后出现」者的值（argparse last-wins
// 语义，fix2 audit low#7：此前 pickNonEmpty 取第一个非空，与 Python 相反——
// `verify -w 16 --workers 8` Go 得 16、Python 得 8）。fs.Visit 是字典序而非
// 命令行序，故按原始 args 里各别名的最后出现位置判定。
// 未显式设置任何别名时返回零值""（由调用方走 missingArgs）。
func pickAliasLastWins(args []string, vals map[string]*string) string {
	norm := map[string]*string{}
	for k, v := range vals {
		norm[strings.TrimLeft(k, "-")] = v // vals 键带横线；args token 无横线
	}
	lastPos := map[string]int{}
	for i, tk := range args {
		name := strings.TrimLeft(tk, "-")
		if j := strings.IndexByte(name, '='); j >= 0 {
			name = name[:j]
		}
		if _, isAlias := norm[name]; isAlias {
			lastPos[name] = i
		}
	}
	best, picked := -1, ""
	for name, p := range norm {
		if o, ok := lastPos[name]; ok && o > best {
			best, picked = o, *p
		}
	}
	return picked
}

// pickIntAliasLastWins 同 pickAliasLastWins 的 int 版；全部未设置回 def。
func pickIntAliasLastWins(args []string, def int, vals map[string]*int) int {
	norm := map[string]*int{}
	for k, v := range vals {
		norm[strings.TrimLeft(k, "-")] = v
	}
	lastPos := map[string]int{}
	for i, tk := range args {
		name := strings.TrimLeft(tk, "-")
		if j := strings.IndexByte(name, '='); j >= 0 {
			name = name[:j]
		}
		if _, isAlias := norm[name]; isAlias {
			lastPos[name] = i
		}
	}
	best, picked, any := -1, def, false
	for name, p := range norm {
		if o, ok := lastPos[name]; ok && o > best {
			best, picked, any = o, *p, true
		}
	}
	if !any {
		return def
	}
	return picked
}

// invalidDomainShape 域名形状白名单（与 subdomain.Run 入口污点闸同规则）：
// 非空、≤253、无路径分隔符/悬浮点组件/控制字符。bad=true 时 why 给出原因。
func invalidDomainShape(d string) (bool, string) {
	v := strings.TrimSpace(d)
	switch {
	case v == "":
		return true, "空"
	case len(v) > 253:
		return true, "超长"
	case strings.ContainsAny(v, `/\`):
		return true, "含路径分隔符"
	case strings.Contains(v, ".."):
		return true, "含悬浮点组件"
	case strings.ContainsFunc(v, func(r rune) bool { return r <= 0x20 || r == 0x7f }):
		return true, "含控制字符/空白"
	case strings.ContainsFunc(v, func(r rune) bool {
		return !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' ||
			r >= '0' && r <= '9' || r == '.' || r == '-')
	}):
		return true, "含域名合法字符集之外的字符（&=?# 等）"
	}
	return false, ""
}

func pickNonEmpty(a, b string) string {
	if a != "" {
		return a
	}
	return b
}

// pickNonEmpty3 三个候选里取第一个非空值。
func pickNonEmpty3(a, b, c string) string {
	if a != "" {
		return a
	}
	return pickNonEmpty(b, c)
}

// pickInt 取非默认值者优先，两个都等于默认则回默认。
func pickInt(a, b, def int) int {
	if a != def {
		return a
	}
	return b
}
