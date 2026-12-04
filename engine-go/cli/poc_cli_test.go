package cli

// poc_cli_test.go —— poc 子命令只读硬化门面验收：
//   - 默认不放行写方法：POST 模板退出码 1，目标零请求；
//   - 模板 allow_mutating: true 但 CLI 未加 --allow-mutating：仍退出 1；
//   - 双开关齐备：POST 真实执行，退出码 0；
//   - helpText 露出 --allow-mutating（桌面/脚本发现面）。
//
// 靶标为本机 httptest，零外网。

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
)

func mustWritePOC(t *testing.T, path, body string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(body), 0o644); err != nil {
		t.Fatalf("写测试模板失败: %v", err)
	}
}

func TestPocCLIAllowMutatingGate(t *testing.T) {
	var hits int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&hits, 1)
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	dir := t.TempDir()
	noDecl := filepath.Join(dir, "post.yaml")
	mustWritePOC(t, noDecl, `id: cli-post
info:
  name: cli 写方法
  severity: info
requests:
  - method: POST
    path: /x
    matchers:
      - type: status
        status: [200]
`)
	decl := filepath.Join(dir, "post-declared.yaml")
	mustWritePOC(t, decl, `id: cli-post-declared
info:
  name: cli 写方法已声明
  severity: info
requests:
  - method: POST
    path: /x
    allow_mutating: true
    matchers:
      - type: status
        status: [200]
`)

	// ① 默认：模板未声明 → 拒绝，退出码 1，零请求
	if code := Run([]string{"poc", "-t", srv.URL, "-p", noDecl}); code != 1 {
		t.Fatalf("默认执行写方法模板 exit %d，want 1", code)
	}
	if n := atomic.LoadInt32(&hits); n != 0 {
		t.Fatalf("被拒模板不应发请求，实际 %d", n)
	}

	// ② 模板已声明但 CLI 未放行 → 仍拒绝
	if code := Run([]string{"poc", "-t", srv.URL, "-p", decl}); code != 1 {
		t.Fatalf("模板已声明但 CLI 未放行 exit %d，want 1", code)
	}
	if n := atomic.LoadInt32(&hits); n != 0 {
		t.Fatalf("被拒模板不应发请求，实际 %d", n)
	}

	// ③ 双开关齐备 → 执行，退出码 0
	if code := Run([]string{"poc", "-t", srv.URL, "-p", decl, "--allow-mutating"}); code != 0 {
		t.Fatalf("双开关放行 exit %d，want 0", code)
	}
	if n := atomic.LoadInt32(&hits); n != 1 {
		t.Fatalf("双开关放行应发 1 条请求，实际 %d", n)
	}

	// ④ helpText 露出新开关
	if !strings.Contains(helpText, "--allow-mutating") {
		t.Error("helpText 应含 --allow-mutating（默认只读的发现面）")
	}
}
