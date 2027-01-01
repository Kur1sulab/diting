package serve

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Kur1sulab/diting/engine-go/cli"
)

func karaEntryTestAt() time.Time {
	return time.Date(2026, 12, 22, 8, 0, 0, 0, time.UTC)
}

func karaEntryFixtureLedger() *Ledger {
	at := karaEntryTestAt()
	return &Ledger{
		Root:   "example.test",
		Assets: []Asset{{Key: "edge.example.test:443", Kind: "port", State: "reachable"}},
		Sightings: []Sighting{
			{ID: "s-1", AssetKey: "edge.example.test:443", Source: "端口观察", At: at},
		},
		Answers: []Answer{{ID: "a-1"}},
	}
}

func karaEntryEmptyLedger() *Ledger {
	return &Ledger{Root: "empty.test", Runs: []LedgerRun{}, Assets: []Asset{}, Sightings: []Sighting{}, Drifts: []Drift{}, Answers: []Answer{}, Events: []EvidenceEvent{}}
}

func karaEntryParseScope(t *testing.T, raw []byte) (KaraScope, map[string]json.RawMessage) {
	t.Helper()
	var top map[string]json.RawMessage
	if err := json.Unmarshal(raw, &top); err != nil {
		t.Fatalf("响应不是 JSON 对象: %v (%s)", err, raw)
	}
	var scope KaraScope
	if err := json.Unmarshal(raw, &scope); err != nil {
		t.Fatalf("解析 KaraScope 失败: %v (%s)", err, raw)
	}
	return scope, top
}

func assertKaraEntryContract(t *testing.T, scope KaraScope, top map[string]json.RawMessage) {
	t.Helper()
	if len(top) != 4 {
		t.Fatalf("顶层字段 = %v，期望恰好 schema/data_nature/generated_at/assets", top)
	}
	for _, key := range []string{"schema", "data_nature", "generated_at", "assets"} {
		if _, ok := top[key]; !ok {
			t.Fatalf("缺少顶层字段 %q: %s", key, top)
		}
	}
	if scope.Schema != "kara.asset-scope/v1" {
		t.Fatalf("schema = %q，期望 kara.asset-scope/v1", scope.Schema)
	}
	if scope.DataNature != "observed_target" {
		t.Fatalf("data_nature = %q，期望 observed_target", scope.DataNature)
	}
	if scope.GeneratedAt.IsZero() {
		t.Fatal("generated_at 为空")
	}
	if scope.Assets == nil {
		t.Fatal("assets 必须是数组而不是 null")
	}
}

// 1. GET /api/jobs/{id}/kara-scope.json: 404 + 200 + contract + 只读。
func TestKaraScopeHTTPJobRoute(t *testing.T) {
	srv := newTestServer(t)
	ledger := karaEntryFixtureLedger()
	job := &Job{ID: "job-kara", Target: "example.test", Kind: "domain", Status: JobDone, Created: karaEntryTestAt(), ledger: ledger}
	srv.store.Add(job)

	mux := buildMux(srv)

	// unknown job -> 404
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/jobs/nope/kara-scope.json", nil))
	if rec.Code != http.StatusNotFound {
		t.Fatalf("未知 job 状态 = %d，期望 404，响应 %s", rec.Code, rec.Body.String())
	}

	// existing job -> 200, kara.asset-scope/v1 contract
	rec = httptest.NewRecorder()
	mux.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/jobs/job-kara/kara-scope.json", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("job kara-scope 状态 = %d，响应 %s", rec.Code, rec.Body.String())
	}
	if ct := rec.Header().Get("Content-Type"); !strings.Contains(ct, "application/json") {
		t.Fatalf("Content-Type = %q，期望 application/json", ct)
	}
	scope, top := karaEntryParseScope(t, rec.Body.Bytes())
	assertKaraEntryContract(t, scope, top)
	if len(scope.Assets) != 1 || scope.Assets[0].AssetKey != "edge.example.test:443" {
		t.Fatalf("assets = %+v，期望 edge.example.test:443", scope.Assets)
	}

	// 只读：不得追加 Answer、不得改写原账本。
	if len(ledger.Answers) != 1 {
		t.Fatalf("HTTP 导出不得追加 Answer，现有 %d 条", len(ledger.Answers))
	}
	if len(ledger.Assets) != 1 || len(ledger.Sightings) != 1 {
		t.Fatalf("HTTP 导出不得改写账本: assets=%d sightings=%d", len(ledger.Assets), len(ledger.Sightings))
	}
}

// 2. Job 账本在磁盘上：HTTP 导出必须读盘、保持文件字节不变。
func TestKaraScopeHTTPJobRoutePersistedLedgerReadOnly(t *testing.T) {
	at := karaEntryTestAt()
	dir := t.TempDir()
	path := ledgerPath(dir)
	if err := saveLedger(path, karaEntryFixtureLedger()); err != nil {
		t.Fatalf("saveLedger: %v", err)
	}
	before, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read ledger before: %v", err)
	}
	srv := newTestServer(t)
	job := &Job{ID: "job-disk", Target: "example.test", Kind: "domain", Status: JobDone, Created: at, ledgerFile: path}
	srv.store.Add(job)

	rec := httptest.NewRecorder()
	buildMux(srv).ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/jobs/job-disk/kara-scope.json", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("状态 = %d，响应 %s", rec.Code, rec.Body.String())
	}
	scope, top := karaEntryParseScope(t, rec.Body.Bytes())
	assertKaraEntryContract(t, scope, top)
	if len(scope.Assets) != 1 || scope.Assets[0].AssetKey != "edge.example.test:443" {
		t.Fatalf("磁盘账本导出 assets = %+v", scope.Assets)
	}
	after, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read ledger after: %v", err)
	}
	if !bytes.Equal(before, after) {
		t.Fatal("HTTP 导出改写了磁盘账本文件")
	}
}

// 3. GET /api/kara-scope.json: 空 ledger（无任务 / 空账本）返回合法空 scope。
func TestKaraScopeHTTPLatestRouteEmptyLedger(t *testing.T) {
	srv := newTestServer(t)
	mux := buildMux(srv)

	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/kara-scope.json", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("空仓库状态 = %d，响应 %s", rec.Code, rec.Body.String())
	}
	scope, top := karaEntryParseScope(t, rec.Body.Bytes())
	assertKaraEntryContract(t, scope, top)
	if len(scope.Assets) != 0 {
		t.Fatalf("空仓库 assets = %+v，期望 []", scope.Assets)
	}
	if !strings.Contains(rec.Body.String(), `"assets":[]`) {
		t.Fatalf("空 ledger assets 必须是 []: %s", rec.Body.String())
	}

	// 有任务但账本为空：仍然 200 + 空 scope（latestTimelineLedger 跳过空账本）。
	srv.store.Add(&Job{ID: "job-empty", Target: "empty.test", Kind: "domain", Status: JobDone, Created: karaEntryTestAt(), ledger: karaEntryEmptyLedger()})
	rec = httptest.NewRecorder()
	mux.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/kara-scope.json", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("空账本状态 = %d，响应 %s", rec.Code, rec.Body.String())
	}
	scope, top = karaEntryParseScope(t, rec.Body.Bytes())
	assertKaraEntryContract(t, scope, top)
	if len(scope.Assets) != 0 {
		t.Fatalf("空账本 assets = %+v，期望 []", scope.Assets)
	}
}

// 4. GET /api/kara-scope.json 使用 latestTimelineLedger 语义：跳过排队空账本，取有证据的任务。
func TestKaraScopeHTTPLatestRouteUsesLatestTimelineLedger(t *testing.T) {
	at := karaEntryTestAt()
	srv := newTestServer(t)
	srv.store.Add(&Job{ID: "job-evidence", Target: "example.test", Kind: "domain", Status: JobDone, Created: at, ledger: karaEntryFixtureLedger()})
	srv.store.Add(&Job{ID: "job-queued", Target: "queued.test", Kind: "domain", Status: JobQueued, Created: at.Add(time.Minute), ledger: karaEntryEmptyLedger()})

	rec := httptest.NewRecorder()
	buildMux(srv).ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/kara-scope.json", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("状态 = %d，响应 %s", rec.Code, rec.Body.String())
	}
	scope, top := karaEntryParseScope(t, rec.Body.Bytes())
	assertKaraEntryContract(t, scope, top)
	if len(scope.Assets) != 1 || scope.Assets[0].AssetKey != "edge.example.test:443" {
		t.Fatalf("latest 导出 assets = %+v，期望取有证据任务的 edge.example.test:443", scope.Assets)
	}
}

// 5. 只读路由拒绝非 GET 方法（405 + Allow）。
func TestKaraScopeHTTPMethodRejection(t *testing.T) {
	srv := newTestServer(t)
	srv.store.Add(&Job{ID: "job-kara", Target: "example.test", Kind: "domain", Status: JobDone, Created: karaEntryTestAt(), ledger: karaEntryFixtureLedger()})
	mux := buildMux(srv)

	for _, path := range []string{"/api/jobs/job-kara/kara-scope.json", "/api/kara-scope.json"} {
		for _, method := range []string{http.MethodPost, http.MethodPut, http.MethodDelete} {
			req := httptest.NewRequest(method, "http://127.0.0.1:8788"+path, strings.NewReader("{}"))
			req.Header.Set("Content-Type", "application/json")
			req.Header.Set("Origin", "http://127.0.0.1:8788")
			req.Header.Set("Sec-Fetch-Site", "same-origin")
			rec := httptest.NewRecorder()
			mux.ServeHTTP(rec, req)
			if rec.Code != http.StatusMethodNotAllowed {
				t.Fatalf("%s %s 状态 = %d，期望 405，响应 %s", method, path, rec.Code, rec.Body.String())
			}
			if allow := rec.Header().Get("Allow"); !strings.Contains(allow, "GET") {
				t.Fatalf("%s %s Allow = %q，期望包含 GET", method, path, allow)
			}
		}
	}
}

// 6. ExportKaraScopeFile: 文件契约、只读、空 ledger。
func TestExportKaraScopeFileContract(t *testing.T) {
	at := karaEntryTestAt()
	dir := t.TempDir()
	ledgerFile := ledgerPath(dir)
	if err := saveLedger(ledgerFile, karaEntryFixtureLedger()); err != nil {
		t.Fatalf("saveLedger: %v", err)
	}
	ledgerBefore, err := os.ReadFile(ledgerFile)
	if err != nil {
		t.Fatalf("read ledger: %v", err)
	}

	outFile := filepath.Join(dir, "exports", "kara-scope.json")
	if err := ExportKaraScopeFile(ledgerFile, "example.test", outFile, at); err != nil {
		t.Fatalf("ExportKaraScopeFile: %v", err)
	}
	raw, err := os.ReadFile(outFile)
	if err != nil {
		t.Fatalf("read export: %v", err)
	}
	scope, top := karaEntryParseScope(t, raw)
	assertKaraEntryContract(t, scope, top)
	if !scope.GeneratedAt.Equal(at) {
		t.Fatalf("generated_at = %s，期望 %s", scope.GeneratedAt, at)
	}
	if len(scope.Assets) != 1 || scope.Assets[0].AssetKey != "edge.example.test:443" {
		t.Fatalf("assets = %+v，期望 edge.example.test:443", scope.Assets)
	}
	ledgerAfter, err := os.ReadFile(ledgerFile)
	if err != nil {
		t.Fatalf("read ledger after: %v", err)
	}
	if !bytes.Equal(ledgerBefore, ledgerAfter) {
		t.Fatal("ExportKaraScopeFile 改写了输入账本")
	}

	// 缺失账本按 loadLedger 语义视为空账本 -> 合法空 scope。
	emptyOut := filepath.Join(dir, "empty.json")
	if err := ExportKaraScopeFile(filepath.Join(dir, "missing.ledger"), "", emptyOut, at); err != nil {
		t.Fatalf("空账本导出失败: %v", err)
	}
	emptyRaw, err := os.ReadFile(emptyOut)
	if err != nil {
		t.Fatalf("read empty export: %v", err)
	}
	emptyScope, emptyTop := karaEntryParseScope(t, emptyRaw)
	assertKaraEntryContract(t, emptyScope, emptyTop)
	if len(emptyScope.Assets) != 0 {
		t.Fatalf("空账本导出应为 assets []: %s", emptyRaw)
	}

	// 零时间拒绝且不产生输出文件。
	zeroOut := filepath.Join(dir, "zero.json")
	if err := ExportKaraScopeFile(ledgerFile, "", zeroOut, time.Time{}); err == nil {
		t.Fatal("零 generated_at 应被拒绝")
	}
	if _, err := os.Stat(zeroOut); !os.IsNotExist(err) {
		t.Fatalf("零时间拒绝后不应产生输出文件: %v", err)
	}
}

// 7. ExportKaraScopeFile 拒绝 symlink / hardlink / 目录输出。
func TestExportKaraScopeFileRejectsUnsafeOutputs(t *testing.T) {
	at := karaEntryTestAt()
	dir := t.TempDir()
	ledgerFile := ledgerPath(dir)
	if err := saveLedger(ledgerFile, karaEntryFixtureLedger()); err != nil {
		t.Fatalf("saveLedger: %v", err)
	}
	sentinel := []byte("sentinel-content")

	// directory
	dirOut := filepath.Join(dir, "out-dir")
	if err := os.MkdirAll(dirOut, 0o755); err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	if err := ExportKaraScopeFile(ledgerFile, "", dirOut, at); err == nil {
		t.Fatal("目录输出应被拒绝")
	}

	// symlink
	target := filepath.Join(dir, "target.json")
	if err := os.WriteFile(target, sentinel, 0o600); err != nil {
		t.Fatalf("write target: %v", err)
	}
	symOut := filepath.Join(dir, "symlink.json")
	if err := os.Symlink(target, symOut); err != nil {
		t.Fatalf("symlink: %v", err)
	}
	if err := ExportKaraScopeFile(ledgerFile, "", symOut, at); err == nil {
		t.Fatal("symlink 输出应被拒绝")
	}
	if got, err := os.ReadFile(target); err != nil || !bytes.Equal(got, sentinel) {
		t.Fatalf("symlink 目标被改写: got=%q err=%v", got, err)
	}
	if fi, err := os.Lstat(symOut); err != nil || fi.Mode()&os.ModeSymlink == 0 {
		t.Fatalf("symlink 输出已被替换: fi=%v err=%v", fi, err)
	}

	// hardlink
	hardTarget := filepath.Join(dir, "hard-target.json")
	if err := os.WriteFile(hardTarget, sentinel, 0o600); err != nil {
		t.Fatalf("write hard target: %v", err)
	}
	hardOut := filepath.Join(dir, "hardlink.json")
	if err := os.Link(hardTarget, hardOut); err != nil {
		t.Fatalf("hardlink: %v", err)
	}
	if err := ExportKaraScopeFile(ledgerFile, "", hardOut, at); err == nil {
		t.Fatal("hardlink 输出应被拒绝")
	}
	if got, err := os.ReadFile(hardTarget); err != nil || !bytes.Equal(got, sentinel) {
		t.Fatalf("hardlink 目标被改写: got=%q err=%v", got, err)
	}

	// 普通已存在文件（nlink=1）允许原子替换。
	regularOut := filepath.Join(dir, "regular.json")
	if err := os.WriteFile(regularOut, []byte("old"), 0o600); err != nil {
		t.Fatalf("write regular: %v", err)
	}
	if err := ExportKaraScopeFile(ledgerFile, "", regularOut, at); err != nil {
		t.Fatalf("普通文件替换应允许: %v", err)
	}
	regRaw, err := os.ReadFile(regularOut)
	if err != nil {
		t.Fatalf("read regular: %v", err)
	}
	regScope, regTop := karaEntryParseScope(t, regRaw)
	assertKaraEntryContract(t, regScope, regTop)
}

// 8. CLI handler smoke：diting export --format kara-scope --ledger --output --generated-at。
func TestCLIExportKaraScopeCommandSmoke(t *testing.T) {
	at := karaEntryTestAt()
	dir := t.TempDir()
	ledgerFile := ledgerPath(dir)
	if err := saveLedger(ledgerFile, karaEntryFixtureLedger()); err != nil {
		t.Fatalf("saveLedger: %v", err)
	}
	outFile := filepath.Join(dir, "kara-scope.json")

	code := cli.Run([]string{
		"export",
		"--format", "kara-scope",
		"--ledger", ledgerFile,
		"--output", outFile,
		"--generated-at", at.Format(time.RFC3339),
	})
	if code != 0 {
		t.Fatalf("cli export 退出码 = %d，期望 0", code)
	}
	raw, err := os.ReadFile(outFile)
	if err != nil {
		t.Fatalf("read export: %v", err)
	}
	scope, top := karaEntryParseScope(t, raw)
	assertKaraEntryContract(t, scope, top)
	if !scope.GeneratedAt.Equal(at) {
		t.Fatalf("generated_at = %s，期望 %s", scope.GeneratedAt, at)
	}
	if len(scope.Assets) != 1 || scope.Assets[0].AssetKey != "edge.example.test:443" {
		t.Fatalf("CLI 导出 assets = %+v", scope.Assets)
	}

	// 参数错误必须是 2，且不产生输出文件。
	for _, args := range [][]string{
		{"export", "--ledger", ledgerFile, "--output", filepath.Join(dir, "bad1.json")},
		{"export", "--format", "wrong", "--ledger", ledgerFile, "--output", filepath.Join(dir, "bad2.json")},
		{"export", "--format", "kara-scope", "--output", filepath.Join(dir, "bad3.json")},
		{"export", "--format", "kara-scope", "--ledger", ledgerFile},
		{"export", "--format", "kara-scope", "--ledger", ledgerFile, "--output", filepath.Join(dir, "bad4.json"), "--generated-at", "not-a-time"},
		{"export", "--format", "kara-scope", "--ledger", ledgerFile, "--output", filepath.Join(dir, "bad5.json"), "--generated-at", "0001-01-01T00:00:00Z"},
	} {
		if code := cli.Run(args); code != 2 {
			t.Fatalf("cli %v 退出码 = %d，期望 2", args, code)
		}
	}
	for i := 1; i <= 5; i++ {
		if _, err := os.Stat(filepath.Join(dir, "bad"+string(rune('0'+i))+".json")); !os.IsNotExist(err) {
			t.Fatalf("参数错误后不应写出 bad%d.json: %v", i, err)
		}
	}

	// 子命令帮助 0。
	if code := cli.Run([]string{"export", "-h"}); code != 0 {
		t.Fatalf("cli export -h 退出码 = %d，期望 0", code)
	}
}
