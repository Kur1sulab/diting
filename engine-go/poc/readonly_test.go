package poc

// readonly_test.go —— POC 只读硬化验收（2026-11-30 设计评审整改）：
// 默认只放行 GET/HEAD/OPTIONS；写方法必须模板 allow_mutating: true 与
// CLI --allow-mutating 双开关同时为真才执行。全部用 httptest 本机靶，
// 零外网请求，且被拒模板断言「一个请求都没发」。

import (
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
)

// writePOC 把 YAML 落到临时文件，返回路径。
func writePOC(t *testing.T, body string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "poc.yaml")
	if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
		t.Fatalf("写测试模板失败: %v", err)
	}
	return p
}

type recordedReq struct {
	method string
	path   string
	body   string
}

type recorder struct {
	mu   sync.Mutex
	reqs []recordedReq
}

func (r *recorder) snapshot() []recordedReq {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]recordedReq(nil), r.reqs...)
}

// newRecorderServer 起一台只记请求、恒回 200 的本机靶。
func newRecorderServer(t *testing.T) (*httptest.Server, *recorder) {
	t.Helper()
	rec := &recorder{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(io.LimitReader(r.Body, 4096))
		rec.mu.Lock()
		rec.reqs = append(rec.reqs, recordedReq{method: r.Method, path: r.URL.Path, body: string(b)})
		rec.mu.Unlock()
		w.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(srv.Close)
	return srv, rec
}

// ① 安全方法集合：GET/HEAD/OPTIONS（大小写、缺省均归一化）恒放行。
func TestSafeMethodsAlwaysAllowed(t *testing.T) {
	for _, m := range []string{"GET", "HEAD", "OPTIONS", "get", "Head", "options", "  get  ", ""} {
		if !IsSafeMethod(m) {
			t.Errorf("IsSafeMethod(%q) = false，want true", m)
		}
		if err := CheckMethod(m, false, false); err != nil {
			t.Errorf("CheckMethod(%q, false, false) = %v，want nil", m, err)
		}
		// 开关怎么组合都不影响安全方法
		if err := CheckMethod(m, true, true); err != nil {
			t.Errorf("CheckMethod(%q, true, true) = %v，want nil", m, err)
		}
	}
	for _, m := range []string{"POST", "PUT", "PATCH", "DELETE", "TRACE", "CONNECT", "FOO"} {
		if IsSafeMethod(m) {
			t.Errorf("IsSafeMethod(%q) = true，写方法/未知方法不应在安全集合", m)
		}
	}
}

// ② 默认拒绝写方法，且错误信息含方法名与两条修法开关。
func TestMutatingMethodsDeniedByDefault(t *testing.T) {
	for _, m := range []string{"POST", "PUT", "PATCH", "DELETE", "TRACE", "FOO"} {
		err := CheckMethod(m, false, false)
		if err == nil {
			t.Fatalf("CheckMethod(%q, false, false) 应拒绝，得到 nil", m)
		}
		msg := err.Error()
		for _, want := range []string{m, "allow_mutating", "--allow-mutating"} {
			if !strings.Contains(msg, want) {
				t.Errorf("%s 的拒绝信息缺少 %q: %s", m, want, msg)
			}
		}
	}
}

// ③ 模板已声明 allow_mutating: true，但 CLI 未放行 → 仍拒绝。
func TestMutatingPOCDeclaredButCLIDenied(t *testing.T) {
	err := CheckMethod("POST", true, false)
	if err == nil {
		t.Fatal("模板声明 + CLI 未放行应拒绝")
	}
	msg := err.Error()
	if !strings.Contains(msg, "POST") || !strings.Contains(msg, "--allow-mutating") {
		t.Errorf("拒绝信息应含方法名与 CLI 开关提示: %s", msg)
	}
}

// CLI 放行但模板未声明 → 同样拒绝（双开关缺一不可）。
func TestMutatingCLIAllowedButPOCNotDeclared(t *testing.T) {
	err := CheckMethod("PUT", false, true)
	if err == nil {
		t.Fatal("CLI 放行 + 模板未声明应拒绝")
	}
	if msg := err.Error(); !strings.Contains(msg, "PUT") || !strings.Contains(msg, "allow_mutating") {
		t.Errorf("拒绝信息应含方法名与模板开关提示: %s", msg)
	}
}

// ④ 双开关同时为真才放行。
func TestMutatingBothSwitchesAllow(t *testing.T) {
	for _, m := range []string{"POST", "PUT", "PATCH", "DELETE"} {
		if err := CheckMethod(m, true, true); err != nil {
			t.Errorf("CheckMethod(%q, true, true) = %v，want nil（双开关已放行）", m, err)
		}
	}
}

// ①（端到端）默认 Options 下 GET/HEAD/OPTIONS 三条真实执行且命中。
func TestRunPOCDefaultAllowsSafeMethodsEndToEnd(t *testing.T) {
	srv, rec := newRecorderServer(t)
	tpl := writePOC(t, `id: safe-methods
info:
  name: 安全方法全放行
  severity: info
requests:
  - method: GET
    path: /a
    matchers:
      - type: status
        status: [200]
  - method: HEAD
    path: /b
    matchers:
      - type: status
        status: [200]
  - method: OPTIONS
    path: /c
    matchers:
      - type: status
        status: [200]
`)
	hit, err := RunWithOptions(srv.URL, tpl, Options{})
	if err != nil {
		t.Fatalf("默认只读不应报错: %v", err)
	}
	if !hit {
		t.Fatal("200 应命中")
	}
	got := rec.snapshot()
	if len(got) != 3 {
		t.Fatalf("应发 3 条只读请求，实际 %d: %+v", len(got), got)
	}
	for i, want := range []string{"GET", "HEAD", "OPTIONS"} {
		if got[i].method != want {
			t.Errorf("第 %d 条方法 = %s，want %s", i+1, got[i].method, want)
		}
	}
}

// ②（端到端）默认拒绝 POST：返回错误、零请求落地（预检先于任何网络动作）。
func TestRunPOCPostDeniedByDefaultNoRequest(t *testing.T) {
	srv, rec := newRecorderServer(t)
	tpl := writePOC(t, `id: post-detect
info:
  name: 写方法探测
  severity: info
requests:
  - method: POST
    path: /write
    body: "x=1"
    matchers:
      - type: status
        status: [200]
`)
	hit, err := RunWithOptions(srv.URL, tpl, Options{})
	if err == nil {
		t.Fatal("默认应拒绝 POST")
	}
	if hit {
		t.Fatal("被拒模板不应命中")
	}
	msg := err.Error()
	if !strings.Contains(msg, "POST") || !strings.Contains(msg, "requests[0]") {
		t.Errorf("错误应含方法名与请求下标: %s", msg)
	}
	if got := rec.snapshot(); len(got) != 0 {
		t.Fatalf("被拒模板不应发任何请求，实际 %d 条: %+v", len(got), got)
	}
}

// ③（端到端）模板 allow_mutating: true 但 CLI 未放行 → 拒绝且零请求。
func TestRunPOCTemplateAllowWithoutCLINoRequest(t *testing.T) {
	srv, rec := newRecorderServer(t)
	tpl := writePOC(t, `id: post-declared
info:
  name: 模板已声明
  severity: info
requests:
  - method: POST
    path: /write
    allow_mutating: true
    body: "x=1"
    matchers:
      - type: status
        status: [200]
`)
	if _, err := RunWithOptions(srv.URL, tpl, Options{}); err == nil {
		t.Fatal("模板已声明但 CLI 未放行，应拒绝")
	} else if !strings.Contains(err.Error(), "--allow-mutating") {
		t.Errorf("错误应提示 CLI 开关: %v", err)
	}
	if got := rec.snapshot(); len(got) != 0 {
		t.Fatalf("被拒模板不应发任何请求，实际 %d 条: %+v", len(got), got)
	}
}

// ④（端到端）双开关放行后 POST 真实执行，方法/体原样送达。
func TestRunPOCPostBothSwitchesExecutes(t *testing.T) {
	srv, rec := newRecorderServer(t)
	tpl := writePOC(t, `id: post-allowed
info:
  name: 双开关放行
  severity: info
requests:
  - method: POST
    path: /write
    allow_mutating: true
    body: "x=1"
    matchers:
      - type: status
        status: [200]
`)
	hit, err := RunWithOptions(srv.URL, tpl, Options{AllowMutating: true})
	if err != nil {
		t.Fatalf("双开关放行不应报错: %v", err)
	}
	if !hit {
		t.Fatal("200 应命中")
	}
	got := rec.snapshot()
	if len(got) != 1 {
		t.Fatalf("应发 1 条 POST，实际 %d: %+v", len(got), got)
	}
	if got[0].method != "POST" || got[0].path != "/write" || got[0].body != "x=1" {
		t.Errorf("请求不符: %+v", got[0])
	}
}
