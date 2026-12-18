package serve

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/Kur1sulab/diting/engine-go/subdomain"
)

func timelineFixture(at time.Time) *Ledger {
	return &Ledger{
		Root: "example.test",
		Assets: []Asset{
			{Key: "edge.example.test", Kind: "host", State: "reachable", FirstHeard: at, LastHeard: at.Add(20 * time.Minute), SightingIDs: []string{"s-edge-1", "s-edge-2"}},
			{Key: "new.example.test", Kind: "host", State: "passive", FirstHeard: at.Add(5 * time.Minute), LastHeard: at.Add(5 * time.Minute), SightingIDs: []string{"s-new-1"}},
			{Key: "gone.example.test", Kind: "host", State: "reachable", FirstHeard: at, LastHeard: at.Add(10 * time.Minute), SightingIDs: []string{"s-gone-1"}},
			{Key: "shift.example.test:443", Kind: "port", State: "confirmed", FirstHeard: at, LastHeard: at.Add(15 * time.Minute), SightingIDs: []string{"s-shift-1"}},
		},
		Sightings: []Sighting{
			{ID: "s-edge-1", AssetKey: "edge.example.test", Source: "子域 / 存活验证", At: at},
			{ID: "s-edge-2", AssetKey: "edge.example.test", Source: "端口观察", At: at.Add(20 * time.Minute)},
			{ID: "s-new-1", AssetKey: "new.example.test", Source: "子域 / 存活验证", At: at.Add(5 * time.Minute)},
			{ID: "s-gone-1", AssetKey: "gone.example.test", Source: "端口观察", At: at.Add(10 * time.Minute)},
			{ID: "s-shift-1", AssetKey: "shift.example.test:443", Source: "HTTP 路径观察", At: at.Add(15 * time.Minute)},
		},
		Drifts: []Drift{
			{ID: "d-new-1", Kind: "新增", AssetKey: "new.example.test", At: at.Add(6 * time.Minute), Evidence: []string{"s-new-1"}},
			{ID: "d-gone-1", Kind: "消失", AssetKey: "gone.example.test", At: at.Add(11 * time.Minute), Evidence: []string{"s-gone-1"}},
			{ID: "d-shift-1", Kind: "状态变化", AssetKey: "shift.example.test:443", FromState: "passive", ToState: "reachable", At: at.Add(16 * time.Minute), Evidence: []string{"s-shift-1"}},
		},
		Answers: []Answer{{ID: "answer-1", Sentence: "只读回答", Receipt: AnswerReceipt{Writes: 0, ReadOnly: true}}},
	}
}

func TestExposureTimelineObservedWithoutDrift(t *testing.T) {
	at := time.Date(2026, 12, 17, 8, 0, 0, 0, time.UTC)
	ledger := &Ledger{
		Root: "example.test",
		Assets: []Asset{{
			Key: "edge.example.test", Kind: "host", State: "reachable",
			FirstHeard: at, LastHeard: at.Add(10 * time.Minute),
			SightingIDs: []string{"s-1", "s-2"},
		}},
		Sightings: []Sighting{
			{ID: "s-1", AssetKey: "edge.example.test", Source: "子域 / 存活验证", At: at},
			{ID: "s-2", AssetKey: "edge.example.test", Source: "端口观察", At: at.Add(10 * time.Minute)},
		},
	}

	timeline := BuildExposureTimeline(ledger, at.Add(time.Hour))
	if timeline.Product != "jianwei" {
		t.Fatalf("product = %q，期望 jianwei", timeline.Product)
	}
	if len(timeline.Entries) != 1 {
		t.Fatalf("entries = %d，期望 1（无 drift 的资产仍要显示 observed）", len(timeline.Entries))
	}
	entry := timeline.Entries[0]
	if entry.AssetKey != "edge.example.test" || entry.ChangeKind != "observed" {
		t.Fatalf("entry = %+v，期望 observed", entry)
	}
	if !entry.FirstSeen.Equal(at) || !entry.LastSeen.Equal(at.Add(10*time.Minute)) {
		t.Fatalf("first/last = %v/%v，期望来自已有目击", entry.FirstSeen, entry.LastSeen)
	}
	if len(entry.EvidenceIDs) != 2 || entry.EvidenceIDs[0] != "s-1" || entry.EvidenceIDs[1] != "s-2" {
		t.Fatalf("evidence_ids = %v，期望真实 sighting 引用 [s-1 s-2]", entry.EvidenceIDs)
	}
}

func TestExposureTimelineMapsNewDisappearedAndChangedDrifts(t *testing.T) {
	at := time.Date(2026, 12, 17, 8, 0, 0, 0, time.UTC)
	ledger := timelineFixture(at)
	timeline := BuildExposureTimeline(ledger, at.Add(time.Hour))
	if timeline.Product != "jianwei" || timeline.GeneratedAt.IsZero() {
		t.Fatalf("timeline identity incomplete: %+v", timeline)
	}
	if len(timeline.Entries) != 4 {
		t.Fatalf("entries = %d，期望 4", len(timeline.Entries))
	}
	byKey := map[string]TimelineEntry{}
	for _, entry := range timeline.Entries {
		byKey[entry.AssetKey] = entry
	}
	cases := []struct {
		key, kind, driftID, sightingID string
	}{
		{"new.example.test", "new", "d-new-1", "s-new-1"},
		{"gone.example.test", "disappeared", "d-gone-1", "s-gone-1"},
		{"shift.example.test:443", "changed", "d-shift-1", "s-shift-1"},
		{"edge.example.test", "observed", "", "s-edge-1"},
	}
	for _, want := range cases {
		entry, ok := byKey[want.key]
		if !ok {
			t.Fatalf("缺少资产条目 %s", want.key)
		}
		if entry.ChangeKind != want.kind {
			t.Errorf("%s change_kind = %q，期望 %q", want.key, entry.ChangeKind, want.kind)
		}
		foundSighting := false
		for _, id := range entry.EvidenceIDs {
			if id == want.sightingID {
				foundSighting = true
			}
		}
		if !foundSighting {
			t.Errorf("%s evidence_ids = %v，缺少真实 sighting %s", want.key, entry.EvidenceIDs, want.sightingID)
		}
		if want.driftID != "" {
			foundDrift := false
			for _, id := range entry.EvidenceIDs {
				if id == want.driftID {
					foundDrift = true
				}
			}
			if !foundDrift {
				t.Errorf("%s evidence_ids = %v，缺少真实 drift %s", want.key, entry.EvidenceIDs, want.driftID)
			}
		}
	}
	if len(ledger.Answers) != 1 || ledger.Answers[0].Sentence != "只读回答" {
		t.Fatalf("ExposureTimeline 不得改写 per-run Answer: %+v", ledger.Answers)
	}
}

func TestExposureTimelineDeduplicatesRepeatedSightings(t *testing.T) {
	at := time.Date(2026, 12, 17, 8, 0, 0, 0, time.UTC)
	ledger := &Ledger{
		Assets: []Asset{{
			Key: "edge.example.test", Kind: "host", State: "reachable",
			FirstHeard: at, LastHeard: at,
			SightingIDs: []string{"s-2", "s-2", "s-1", "s-1"},
		}},
		Sightings: []Sighting{
			{ID: "s-1", AssetKey: "edge.example.test", Source: "端口观察", At: at},
			{ID: "s-1", AssetKey: "edge.example.test", Source: "端口观察", At: at},
			{ID: "s-2", AssetKey: "edge.example.test", Source: "子域 / 存活验证", At: at.Add(5 * time.Minute)},
			{ID: "s-2", AssetKey: "edge.example.test", Source: "子域 / 存活验证", At: at.Add(5 * time.Minute)},
		},
		Drifts: []Drift{{
			ID: "d-1", Kind: "状态变化", AssetKey: "edge.example.test", At: at.Add(6 * time.Minute),
			Evidence: []string{"s-2", "s-2", "s-1", "s-1"},
		}},
	}

	timeline := BuildExposureTimeline(ledger, at.Add(time.Hour))
	if len(timeline.Entries) != 1 {
		t.Fatalf("重复目击不得生成多条资产条目，entries=%d", len(timeline.Entries))
	}
	entry := timeline.Entries[0]
	seen := map[string]int{}
	for _, id := range entry.EvidenceIDs {
		seen[id]++
	}
	for id, count := range seen {
		if count != 1 {
			t.Errorf("evidence_ids 含重复引用 %s × %d: %v", id, count, entry.EvidenceIDs)
		}
	}
	if len(entry.EvidenceIDs) != 3 || seen["d-1"] != 1 || seen["s-1"] != 1 || seen["s-2"] != 1 {
		t.Fatalf("evidence_ids = %v，期望去重后只有真实 drift+sighting 引用", entry.EvidenceIDs)
	}
	if !entry.FirstSeen.Equal(at) || !entry.LastSeen.Equal(at.Add(5*time.Minute)) {
		t.Fatalf("重复目击不得改变 first/last: %v/%v", entry.FirstSeen, entry.LastSeen)
	}
}

func TestExposureTimelineDoesNotFabricateChangeWithoutEvidence(t *testing.T) {
	at := time.Date(2026, 12, 17, 8, 0, 0, 0, time.UTC)
	ledger := &Ledger{
		Assets: []Asset{
			{Key: "empty-evidence.example.test", Kind: "host", State: "reachable", FirstHeard: at, LastHeard: at, SightingIDs: []string{"s-1"}},
			{Key: "ghost-evidence.example.test", Kind: "host", State: "reachable", FirstHeard: at, LastHeard: at, SightingIDs: []string{"s-2"}},
		},
		Sightings: []Sighting{
			{ID: "s-1", AssetKey: "empty-evidence.example.test", Source: "子域 / 存活验证", At: at},
			{ID: "s-2", AssetKey: "ghost-evidence.example.test", Source: "子域 / 存活验证", At: at},
		},
		Drifts: []Drift{
			{ID: "d-no-evidence", Kind: "状态变化", AssetKey: "empty-evidence.example.test", At: at.Add(time.Minute), Evidence: nil},
			{ID: "d-ghost-evidence", Kind: "新增", AssetKey: "ghost-evidence.example.test", At: at.Add(2 * time.Minute), Evidence: []string{"s-ghost", "s-1"}},
		},
	}

	timeline := BuildExposureTimeline(ledger, at.Add(time.Hour))
	if len(timeline.Entries) != 2 {
		t.Fatalf("entries = %d，期望 2", len(timeline.Entries))
	}
	for _, entry := range timeline.Entries {
		if entry.ChangeKind != "observed" {
			t.Errorf("%s 无有效 evidence 的 drift 不得伪造变化，change_kind=%q", entry.AssetKey, entry.ChangeKind)
		}
		for _, id := range entry.EvidenceIDs {
			if id == "d-no-evidence" || id == "d-ghost-evidence" || id == "s-ghost" {
				t.Errorf("%s 引用了无效证据 %s: %v", entry.AssetKey, id, entry.EvidenceIDs)
			}
		}
		if len(entry.EvidenceIDs) != 1 {
			t.Errorf("%s evidence_ids = %v，期望只保留本资产真实 sighting", entry.AssetKey, entry.EvidenceIDs)
		}
	}
}

func TestTimelineEndpointReturnsLedgerDerivedEntries(t *testing.T) {
	at := time.Date(2026, 12, 17, 8, 0, 0, 0, time.UTC)
	srv := newTestServer(t)
	ledger := timelineFixture(at)
	j := &Job{
		ID: "job-timeline", Target: "example.test", Kind: "domain", Status: JobDone,
		Created: at, ledger: ledger, subs: map[chan Event]struct{}{},
	}
	srv.store.Add(j)
	mux := buildMux(srv)

	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/timeline", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("/api/timeline = %d: %s", rec.Code, rec.Body.String())
	}
	var body struct {
		Product     string          `json:"product"`
		GeneratedAt time.Time       `json:"generated_at"`
		Entries     []TimelineEntry `json:"entries"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatalf("timeline 响应不是 JSON: %v", err)
	}
	if body.Product != "jianwei" {
		t.Errorf("product = %q，期望 jianwei", body.Product)
	}
	if body.GeneratedAt.IsZero() {
		t.Error("generated_at 不得为零值")
	}
	if len(body.Entries) != 4 {
		t.Fatalf("entries = %d，期望 4", len(body.Entries))
	}
	sightings := map[string]bool{}
	for _, s := range ledger.Sightings {
		sightings[s.ID] = true
	}
	for _, entry := range body.Entries {
		if entry.AssetKey == "" || entry.ChangeKind == "" || len(entry.EvidenceIDs) == 0 {
			t.Errorf("entry 字段不完整: %+v", entry)
		}
		if entry.FirstSeen.IsZero() || entry.LastSeen.IsZero() {
			t.Errorf("entry 时间不完整: %+v", entry)
		}
		for _, id := range entry.EvidenceIDs {
			if !sightings[id] && id != "d-new-1" && id != "d-gone-1" && id != "d-shift-1" {
				t.Errorf("entry %s 引用了账本里不存在的证据 %s", entry.AssetKey, id)
			}
		}
	}
	if len(ledger.Answers) != 1 || ledger.Answers[0].ID != "answer-1" {
		t.Fatalf("/api/timeline 不得写入 per-run Answer: %+v", ledger.Answers)
	}
	t.Logf("GET /api/timeline -> product=%s generated_at=%s entries=%d", body.Product, body.GeneratedAt.UTC().Format(time.RFC3339), len(body.Entries))
}

func TestTimelineEndpointEmptyAndMissingJob(t *testing.T) {
	srv := newTestServer(t)
	mux := buildMux(srv)

	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/timeline", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("空账本 /api/timeline = %d", rec.Code)
	}
	if !strings.Contains(rec.Body.String(), `"entries":[]`) {
		t.Errorf("空账本必须返回空数组 entries: %s", rec.Body.String())
	}
	if !strings.Contains(rec.Body.String(), `"product":"jianwei"`) {
		t.Errorf("空账本也必须带 product=jianwei: %s", rec.Body.String())
	}

	rec = httptest.NewRecorder()
	mux.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/timeline?job=nope", nil))
	if rec.Code != http.StatusNotFound {
		t.Errorf("/api/timeline?job=nope = %d，期望 404", rec.Code)
	}
}

func TestMapDriftChangeKindUnknownKinds(t *testing.T) {
	for _, tc := range []struct{ kind, want string }{
		{"新增", ChangeNew},
		{"消失", ChangeDisappeared},
		{"状态变化", ChangeChanged},
		{"NEW", ChangeNew},
		{"状态变更", ChangeChanged},
		{"未知变化", ChangeUnknown},
		{"", ChangeUnknown},
	} {
		if got := mapDriftChangeKind(tc.kind); got != tc.want {
			t.Errorf("mapDriftChangeKind(%q) = %q，期望 %q", tc.kind, got, tc.want)
		}
	}

	at := time.Date(2026, 12, 17, 8, 0, 0, 0, time.UTC)
	ledger := &Ledger{
		Assets:    []Asset{{Key: "edge.example.test", Kind: "host", State: "reachable", FirstHeard: at, LastHeard: at, SightingIDs: []string{"s-1"}}},
		Sightings: []Sighting{{ID: "s-1", AssetKey: "edge.example.test", Source: "子域 / 存活验证", At: at}},
		Drifts:    []Drift{{ID: "d-unknown", Kind: "全新的差异种类", AssetKey: "edge.example.test", At: at, Evidence: []string{"s-1"}}},
	}
	timeline := BuildExposureTimeline(ledger, at.Add(time.Hour))
	if len(timeline.Entries) != 1 || timeline.Entries[0].ChangeKind != ChangeUnknown {
		t.Fatalf("未知 Kind 应返回 unknown: %+v", timeline.Entries)
	}
	if !containsAll(timeline.Entries[0].EvidenceIDs, "d-unknown", "s-1") {
		t.Errorf("未知 Kind 仍须引用真实 drift+sighting: %v", timeline.Entries[0].EvidenceIDs)
	}
}

func TestExposureTimelineReportsMissingSightingReason(t *testing.T) {
	at := time.Date(2026, 12, 17, 8, 0, 0, 0, time.UTC)
	ledger := &Ledger{
		Assets: []Asset{
			{Key: "silent.example.test", Kind: "host", State: "passive", FirstHeard: at, LastHeard: at, SightingIDs: []string{"ghost-sighting"}},
			{Key: "with-sighting.example.test", Kind: "host", State: "reachable", FirstHeard: at, LastHeard: at, SightingIDs: []string{"s-real"}},
		},
		Sightings: []Sighting{{ID: "s-real", AssetKey: "with-sighting.example.test", Source: "子域 / 存活验证", At: at}},
	}
	timeline := BuildExposureTimeline(ledger, at.Add(time.Hour))
	if len(timeline.Entries) != 2 {
		t.Fatalf("entries = %d，期望 2（无目击资产也要保留并报缺失原因）", len(timeline.Entries))
	}
	byKey := map[string]TimelineEntry{}
	for _, entry := range timeline.Entries {
		byKey[entry.AssetKey] = entry
	}
	silent, ok := byKey["silent.example.test"]
	if !ok {
		t.Fatalf("缺少无目击资产条目: %+v", timeline.Entries)
	}
	if silent.ChangeKind != ChangeUnknown || silent.MissingReason != MissingReasonNoSighting {
		t.Errorf("无目击资产必须显示 unknown + missing_reason，得到 %+v", silent)
	}
	if silent.EvidenceIDs == nil || len(silent.EvidenceIDs) != 0 {
		t.Errorf("无目击资产 evidence_ids 必须是空数组而不是伪造引用: %#v", silent.EvidenceIDs)
	}
	if real := byKey["with-sighting.example.test"]; real.ChangeKind != ChangeObserved || real.MissingReason != "" {
		t.Errorf("有目击资产不应被报缺失: %+v", real)
	}
}

func TestExposureTimelineRecordResultChangedCitesDriftOldAndTriggeringSighting(t *testing.T) {
	at := time.Date(2026, 12, 17, 8, 0, 0, 0, time.UTC)
	ledger := &Ledger{}
	first := &Result{
		Target: "example.test", Base: "https://example.test",
		Subs: []subdomain.VerifyRow{{Host: "edge.example.test", Alive: false}},
	}
	second := &Result{
		Target: "example.test", Base: "https://example.test",
		Subs: []subdomain.VerifyRow{{Host: "edge.example.test", Alive: true}},
	}
	ledger.RecordResult("run-1", "", first, at)
	ledger.RecordResult("run-2", "", second, at.Add(10*time.Minute))

	if len(ledger.Drifts) != 1 {
		t.Fatalf("RecordResult 应生成 1 条 drift: %+v", ledger.Drifts)
	}
	drift := ledger.Drifts[0]
	if drift.ID != "run-2-drift-1" || len(drift.Evidence) != 1 || drift.Evidence[0] != "run-1-sighting-1" {
		t.Fatalf("真实 Drift 形状应为本次 Sighting 之前的旧证据: %+v", drift)
	}
	if len(ledger.Assets) != 1 || len(ledger.Assets[0].SightingIDs) != 2 {
		t.Fatalf("资产应有两个目击: %+v", ledger.Assets)
	}
	answersBefore := len(ledger.Answers)

	timeline := BuildExposureTimeline(ledger, at.Add(time.Hour))
	if len(ledger.Answers) != answersBefore {
		t.Fatalf("timeline 不得追加 Answer: before=%d after=%d", answersBefore, len(ledger.Answers))
	}
	if len(timeline.Entries) != 1 {
		t.Fatalf("entries = %d，期望 1", len(timeline.Entries))
	}
	entry := timeline.Entries[0]
	if entry.AssetKey != "edge.example.test" || entry.ChangeKind != ChangeChanged {
		t.Fatalf("entry = %+v，期望 changed", entry)
	}
	for _, want := range []string{drift.ID, "run-1-sighting-1", "run-2-sighting-2"} {
		if !containsAll(entry.EvidenceIDs, want) {
			t.Errorf("changed evidence_ids = %v，缺少 %s（需含 drift、旧证据、触发变化的最新 sighting）", entry.EvidenceIDs, want)
		}
	}
	if len(entry.EvidenceIDs) != 3 {
		t.Errorf("changed evidence_ids 不应重复: %v", entry.EvidenceIDs)
	}
	if !entry.FirstSeen.Equal(at) || !entry.LastSeen.Equal(at.Add(10*time.Minute)) {
		t.Errorf("first/last = %v/%v", entry.FirstSeen, entry.LastSeen)
	}
}

func TestTimelineEndpointSurfacesNoSightingReason(t *testing.T) {
	at := time.Date(2026, 12, 17, 8, 0, 0, 0, time.UTC)
	srv := newTestServer(t)
	ledger := &Ledger{Assets: []Asset{{Key: "silent.example.test", Kind: "host", State: "passive", FirstHeard: at, LastHeard: at}}}
	j := &Job{ID: "job-missing-sighting", Target: "example.test", Kind: "domain", Status: JobDone, Created: at, ledger: ledger}
	srv.store.Add(j)

	rec := httptest.NewRecorder()
	buildMux(srv).ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/timeline?job=job-missing-sighting", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("/api/timeline?job=job-missing-sighting = %d: %s", rec.Code, rec.Body.String())
	}
	raw := rec.Body.String()
	for _, fragment := range []string{`"change_kind":"unknown"`, `"evidence_ids":[]`, `"missing_reason":"no_valid_sighting"`} {
		if !strings.Contains(raw, fragment) {
			t.Errorf("无目击响应缺少 %s: %s", fragment, raw)
		}
	}
}

func TestTimelineEndpointLoadsPersistedLedgerForExistingJob(t *testing.T) {
	at := time.Date(2026, 12, 17, 8, 0, 0, 0, time.UTC)
	dir := t.TempDir()
	path := ledgerPath(dir)
	if err := saveLedger(path, timelineFixture(at)); err != nil {
		t.Fatalf("saveLedger: %v", err)
	}
	srv := newTestServer(t)
	job := &Job{ID: "job-disk", Target: "example.test", Kind: "domain", Status: JobDone, Created: at, ledgerFile: path}
	srv.store.Add(job)

	rec := httptest.NewRecorder()
	buildMux(srv).ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/timeline?job=job-disk", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("/api/timeline?job=job-disk = %d: %s", rec.Code, rec.Body.String())
	}
	var body struct {
		Product     string          `json:"product"`
		GeneratedAt time.Time       `json:"generated_at"`
		Entries     []TimelineEntry `json:"entries"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatalf("解析 timeline: %v", err)
	}
	if body.Product != "jianwei" || len(body.Entries) != 4 {
		t.Fatalf("磁盘账本加载结果不符: product=%s entries=%d", body.Product, len(body.Entries))
	}
	job.mu.Lock()
	cached := job.ledger
	job.mu.Unlock()
	if cached == nil || len(cached.Answers) != 1 {
		t.Fatalf("磁盘加载后应缓存账本且保持 Answer 原状: %+v", cached)
	}
}

func TestTimelineEndpointNoParamSkipsEmptyQueuedJob(t *testing.T) {
	at := time.Date(2026, 12, 17, 8, 0, 0, 0, time.UTC)
	srv := newTestServer(t)
	oldJob := &Job{ID: "job-with-evidence", Target: "example.test", Kind: "domain", Status: JobDone, Created: at, ledger: timelineFixture(at)}
	queuedEmpty := &Job{
		ID: "job-queued-empty", Target: "queued.example.test", Kind: "domain", Status: JobQueued, Created: at.Add(time.Minute),
		ledger: &Ledger{Root: "queued.example.test", Runs: []LedgerRun{}, Assets: []Asset{}, Sightings: []Sighting{}, Drifts: []Drift{}, Answers: []Answer{}, Events: []EvidenceEvent{}},
	}
	srv.store.Add(oldJob)
	srv.store.Add(queuedEmpty) // newer queued job with only an empty ledger

	rec := httptest.NewRecorder()
	buildMux(srv).ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/timeline", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("/api/timeline = %d: %s", rec.Code, rec.Body.String())
	}
	var body struct {
		Entries []TimelineEntry `json:"entries"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatalf("解析 timeline: %v", err)
	}
	if len(body.Entries) != 4 {
		t.Fatalf("无参 latest 不得选空 ledger 的 queued job，entries=%d", len(body.Entries))
	}
	for _, entry := range body.Entries {
		if entry.AssetKey == "queued.example.test" {
			t.Fatalf("返回了 queued 空 job 的资产: %+v", entry)
		}
	}

	emptySrv := newTestServer(t)
	emptySrv.store.Add(&Job{
		ID: "job-queued-only", Target: "queued.example.test", Kind: "domain", Status: JobQueued, Created: at,
		ledger: &Ledger{Root: "queued.example.test", Runs: []LedgerRun{}, Assets: []Asset{}, Sightings: []Sighting{}, Drifts: []Drift{}, Answers: []Answer{}, Events: []EvidenceEvent{}},
	})
	rec = httptest.NewRecorder()
	buildMux(emptySrv).ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/timeline", nil))
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"entries":[]`) {
		t.Fatalf("只有空 queued job 时应返回空 entries: %d %s", rec.Code, rec.Body.String())
	}
}

func containsAll(ids []string, wants ...string) bool {
	set := map[string]bool{}
	for _, id := range ids {
		set[id] = true
	}
	for _, want := range wants {
		if !set[want] {
			return false
		}
	}
	return true
}
