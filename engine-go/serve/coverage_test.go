package serve

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// covWrite 夹具落盘小工具。
func covWrite(t *testing.T, dir, name, content string) {
	t.Helper()
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, name), []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}

// 空根目录（out/ 不存在）= 空态而非错误：7 列横轴仍在，0 行。
func TestCoverageAtEmptyRoot(t *testing.T) {
	v := coverageAt(filepath.Join(t.TempDir(), "nonexistent"), nil)
	if len(v.Checks) != 7 {
		t.Fatalf("checks = %d, want 7", len(v.Checks))
	}
	if len(v.Targets) != 0 || v.Summary.Cells != 0 {
		t.Fatalf("empty root should yield 0 targets: %+v", v.Summary)
	}
}

// 覆盖判定 + 基线 k/8 + 坏 JSON 不崩溃 + 测试夹具目录被跳过 + 汇总计数。
func TestCoverageAtThreeStates(t *testing.T) {
	root := t.TempDir()

	// example.com：子域命中 2 / 端口命中 2（扫 100）/ 路径已跑无命中 /
	// 指纹、API、JS 未跑 / 基线 2/8 且 1 处 warn。
	d := filepath.Join(root, "example.com")
	covWrite(t, d, "subdomains.txt", "a.example.com\nb.example.com\n\n")
	covWrite(t, d, "ports.json", `{"scanned":100,"open":[{"port":80},{"port":443}]}`)
	covWrite(t, d, "paths.json", `{"alive":[]}`)
	covWrite(t, d, "secheaders.json", `{"check":"secheaders","risks":[{"level":"warn","title":"HSTS 缺失"}]}`)
	covWrite(t, d, "webfiles.json", `{"check":"webfiles","risks":[{"level":"ok","title":"无"}]}`)

	// broken.test：ports.json 损坏 → 已跑但状态为 broken，其余未跑。
	b := filepath.Join(root, "broken.test")
	covWrite(t, b, "ports.json", `{invalid json`)

	// 测试夹具目录必须被跳过。
	covWrite(t, filepath.Join(root, "_unittest"), "ports.json", `{"open":[{}]}`)
	// patchdiff 是工具固定产物目录（补丁差异），不是资产目标，同样必须跳过。
	covWrite(t, filepath.Join(root, "patchdiff"), "patchdiff.json", `{"diffs":[]}`)

	v := coverageAt(root, nil)
	if len(v.Targets) != 2 {
		t.Fatalf("targets = %d, want 2 (_unittest/patchdiff skipped)", len(v.Targets))
	}
	byName := map[string]CoverageTarget{}
	for _, row := range v.Targets {
		byName[row.Target] = row
	}

	ex := byName["example.com"]
	if ex.Kind != "domain" {
		t.Fatalf("example.com kind = %q", ex.Kind)
	}
	want := map[string]struct {
		state string
		n     int
		text  string
	}{
		"subs":     {"hits", 2, "2"},
		"ports":    {"hits", 2, "2"},
		"finger":   {"missing", 0, "未跑"},
		"paths":    {"empty", 0, "0"},
		"api":      {"missing", 0, "未跑"},
		"jsintel":  {"missing", 0, "未跑"},
		"baseline": {"hits", 1, "2/8"},
	}
	for key, w := range want {
		c := ex.Cells[key]
		if c.State != w.state || c.N != w.n || c.Text != w.text {
			t.Errorf("example.com/%s = %+v, want state=%s n=%d text=%s", key, c, w.state, w.n, w.text)
		}
	}
	if ex.Missing != 3 {
		t.Errorf("example.com missing = %d, want 3", ex.Missing)
	}
	if ex.Broken != 0 {
		t.Errorf("example.com broken = %d, want 0", ex.Broken)
	}
	if !ex.Cells["baseline"].Partial {
		t.Errorf("baseline 2/8 should be flagged partial")
	}

	br := byName["broken.test"]
	if br.Cells["ports"].State != "broken" {
		t.Errorf("broken ports state = %q, want broken (ran but unparseable)", br.Cells["ports"].State)
	}
	if br.Missing != 6 {
		t.Errorf("broken.test missing = %d, want 6", br.Missing)
	}
	if br.Broken != 1 {
		t.Errorf("broken.test broken = %d, want 1", br.Broken)
	}

	if br.Cells["ports"].Text != "损坏" || !strings.Contains(br.Cells["ports"].Detail, "解析失败") {
		t.Errorf("broken ports explanation = %+v, want explicit broken result", br.Cells["ports"])
	}

	// 汇总：2 目标 × 7 列 = 14 格；missing 3+6=9，empty 1，hits 3，broken 1。
	s := v.Summary
	if s.Targets != 2 || s.Cells != 14 || s.Missing != 9 || s.Empty != 1 || s.Hits != 3 || s.Broken != 1 {
		t.Fatalf("summary = %+v, want {targets:2 cells:14 missing:9 empty:1 hits:3 broken:1}", s)
	}
	if raw, err := json.Marshal(s); err != nil || !strings.Contains(string(raw), `"broken":1`) {
		t.Fatalf("summary should expose broken count, got %s (err=%v)", raw, err)
	}
}

// 读取错误（这里用目录伪装成 ports.json）不能退化成「未跑」。
func TestCoverageReadErrorIsBroken(t *testing.T) {
	root := t.TempDir()
	dir := filepath.Join(root, "read-error.test")
	if err := os.MkdirAll(filepath.Join(dir, "ports.json"), 0o755); err != nil {
		t.Fatal(err)
	}

	v := coverageAt(root, nil)
	cell := v.Targets[0].Cells["ports"]
	if cell.State != "broken" || cell.Text != "损坏" {
		t.Fatalf("read error cell = %+v, want broken/损坏", cell)
	}
	if !strings.Contains(cell.Detail, "读取失败") {
		t.Fatalf("read error detail = %q, want read failure explanation", cell.Detail)
	}
}

// 超过读取上限的真实产物也不能退化成「未跑」。使用稀疏本地文件，不写入真实数据。
func TestCoverageOversizedArtifactIsBroken(t *testing.T) {
	root := t.TempDir()
	dir := filepath.Join(root, "oversized.test")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	f, err := os.Create(filepath.Join(dir, "ports.json"))
	if err != nil {
		t.Fatal(err)
	}
	if err := f.Truncate(coverageReadCap + 1); err != nil {
		_ = f.Close()
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}

	v := coverageAt(root, nil)
	cell := v.Targets[0].Cells["ports"]
	if cell.State != "broken" || cell.Text != "损坏" {
		t.Fatalf("oversized cell = %+v, want broken/损坏", cell)
	}
	if !strings.Contains(cell.Detail, "过大") {
		t.Fatalf("oversized detail = %q, want size explanation", cell.Detail)
	}
}

// 基线坏 JSON 不能被当成已读且无风险；有效空产物仍保持 empty。
func TestCoverageBaselineBrokenAndEmpty(t *testing.T) {
	root := t.TempDir()
	broken := filepath.Join(root, "baseline-broken.test")
	covWrite(t, broken, "secheaders.json", `{invalid json`)
	errorEnvelope := filepath.Join(root, "baseline-error.test")
	covWrite(t, errorEnvelope, "secheaders.json", `{"risks":[],"error":"timeout"}`)
	empty := filepath.Join(root, "baseline-empty.test")
	covWrite(t, empty, "secheaders.json", `{"risks":[]}`)

	v := coverageAt(root, nil)
	rows := map[string]CoverageTarget{}
	for _, row := range v.Targets {
		rows[row.Target] = row
	}
	if got := rows["baseline-broken.test"].Cells["baseline"]; got.State != "broken" || got.Text != "1/8" {
		t.Fatalf("broken baseline = %+v, want broken 1/8", got)
	}
	if !strings.Contains(rows["baseline-broken.test"].Cells["baseline"].Detail, "损坏") {
		t.Fatalf("broken baseline detail = %q, want damage explanation", rows["baseline-broken.test"].Cells["baseline"].Detail)
	}
	if got := rows["baseline-error.test"].Cells["baseline"]; got.State != "broken" || got.Text != "1/8" {
		t.Fatalf("error-envelope baseline = %+v, want broken 1/8", got)
	}
	if !strings.Contains(rows["baseline-error.test"].Cells["baseline"].Detail, "timeout") {
		t.Fatalf("error-envelope detail = %q, want recorded failure", rows["baseline-error.test"].Cells["baseline"].Detail)
	}
	if got := rows["baseline-empty.test"].Cells["baseline"]; got.State != "empty" || got.Text != "1/8" {
		t.Fatalf("empty baseline = %+v, want empty 1/8", got)
	}
	if s := v.Summary; s.Broken != 2 || s.Empty != 1 || s.Missing != 18 || s.Cells != 21 {
		t.Fatalf("baseline summary = %+v, want cells=21 missing=18 empty=1 broken=2", s)
	}
}

// IP:port 目标目录判 ip；在跑任务行置顶并带上 job 关联。
func TestCoverageJobLinkAndSort(t *testing.T) {
	root := t.TempDir()
	covWrite(t, filepath.Join(root, "example.com"), "subdomains.txt", "a.example.com\n")
	covWrite(t, filepath.Join(root, "127.0.0.1_18080"), "ports.json", `{"scanned":1,"open":[]}`)

	jobs := []*JobView{{ID: "j9", Target: "127.0.0.1:18080", Status: JobRunning}}
	v := coverageAt(root, jobs)
	if len(v.Targets) != 2 {
		t.Fatalf("targets = %d", len(v.Targets))
	}
	first := v.Targets[0]
	if first.Target != "127.0.0.1_18080" || first.JobID != "j9" || first.JobStatus != JobRunning {
		t.Fatalf("running job row should sort first with link: %+v", first)
	}
	if first.Kind != "ip" {
		t.Fatalf("kind = %q, want ip", first.Kind)
	}
	if first.Cells["ports"].State != "empty" {
		t.Fatalf("ports with open=[] should be empty: %+v", first.Cells["ports"])
	}
}

// HTTP 层：GET /api/coverage 200 + JSON 形状（7 列、summary 与行数自洽）。
func TestCoverageHandler(t *testing.T) {
	s := newTestServer(t)
	mux := buildMux(s)
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/coverage", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200", rec.Code)
	}
	var v CoverageView
	if err := json.Unmarshal(rec.Body.Bytes(), &v); err != nil {
		t.Fatalf("bad json: %v", err)
	}
	if len(v.Checks) != 7 {
		t.Fatalf("checks = %d, want 7", len(v.Checks))
	}
	if v.Summary.Cells != 7*len(v.Targets) {
		t.Fatalf("summary.cells = %d, targets = %d", v.Summary.Cells, len(v.Targets))
	}
	if ct := rec.Header().Get("Content-Type"); ct != "application/json; charset=utf-8" {
		t.Fatalf("content-type = %q", ct)
	}
}
