package serve

import (
	"bytes"
	"encoding/json"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Kur1sulab/diting/engine-go/fingerprint"
	"github.com/Kur1sulab/diting/engine-go/paths"
	"github.com/Kur1sulab/diting/engine-go/portscan"
	"github.com/Kur1sulab/diting/engine-go/subdomain"
)

func karaScopeTestNow() time.Time {
	return time.Date(2026, 12, 22, 9, 30, 0, 0, time.UTC)
}

func mustExportKaraScope(t *testing.T, ledger *Ledger, now time.Time) KaraScope {
	t.Helper()
	scope, err := ExportKaraScope(NewLedgerSnapshot(ledger), now)
	if err != nil {
		t.Fatalf("ExportKaraScope: %v", err)
	}
	return scope
}

func scopeAssetByKey(t *testing.T, scope KaraScope, key string) KaraScopeAsset {
	t.Helper()
	for _, asset := range scope.Assets {
		if asset.AssetKey == key {
			return asset
		}
	}
	t.Fatalf("scope 缺少资产 %q；实得 %v", key, scopeAssetKeys(scope))
	return KaraScopeAsset{}
}

func scopeAssetKeys(scope KaraScope) []string {
	keys := make([]string, 0, len(scope.Assets))
	for _, asset := range scope.Assets {
		keys = append(keys, asset.AssetKey)
	}
	return keys
}

// 1. schema / data_nature / generated_at 必须是精确顶层字段，不多不少。
func TestKaraScopeExportSchemaTopLevelFields(t *testing.T) {
	now := karaScopeTestNow()
	ledger := &Ledger{Root: "example.com"}
	ledger.RecordResult("run-1", t.TempDir(), &Result{
		Target: "example.com",
		Base:   "https://example.com",
		Ports:  []portscan.Row{{Port: 443, Open: true, Service: "HTTPS"}},
	}, now.Add(-time.Minute))

	scope := mustExportKaraScope(t, ledger, now)
	raw, err := json.Marshal(scope)
	if err != nil {
		t.Fatalf("marshal scope: %v", err)
	}
	var top map[string]json.RawMessage
	if err := json.Unmarshal(raw, &top); err != nil {
		t.Fatalf("scope is not a JSON object: %v", err)
	}
	if len(top) != 4 {
		t.Fatalf("顶层字段 = %v，期望恰好 schema/data_nature/generated_at/assets", top)
	}
	for _, key := range []string{"schema", "data_nature", "generated_at", "assets"} {
		if _, ok := top[key]; !ok {
			t.Fatalf("缺少顶层字段 %q", key)
		}
	}
	if scope.Schema != "kara.asset-scope/v1" {
		t.Fatalf("schema = %q，期望 kara.asset-scope/v1", scope.Schema)
	}
	if strings.TrimSpace(scope.DataNature) == "" || scope.DataNature != KaraScopeDataNature {
		t.Fatalf("data_nature 必须显式且等于 %q，实得 %q", KaraScopeDataNature, scope.DataNature)
	}
	if scope.DataNature != "observed_target" {
		t.Fatalf("data_nature = %q，期望 observed_target", scope.DataNature)
	}
	if scope.DataNature == "synthetic_lab" {
		t.Fatal("台账导出不是合成实验室数据，data_nature 不能写成 synthetic_lab")
	}
	if !scope.GeneratedAt.Equal(now) {
		t.Fatalf("generated_at = %s，期望 %s", scope.GeneratedAt, now)
	}
	var generatedAt string
	if err := json.Unmarshal(top["generated_at"], &generatedAt); err != nil {
		t.Fatalf("generated_at 不是时间字符串: %v", err)
	}
	parsed, err := time.Parse(time.RFC3339Nano, generatedAt)
	if err != nil || !parsed.Equal(now) {
		t.Fatalf("generated_at 回读 = %q (%v)，期望 %s", generatedAt, err, now)
	}
	if len(scope.Assets) != 1 {
		t.Fatalf("assets = %v，期望 1 条合并后的 example.com:443", scopeAssetKeys(scope))
	}
}

// 2. 同一 host:port 的不同资产形态（port / url / 带路径 url）合并成一条，排序稳定。
func TestKaraScopeExportMergesSameHostPortAndSortsStably(t *testing.T) {
	now := karaScopeTestNow()
	at := now.Add(-2 * time.Hour)
	ledger := &Ledger{
		Root: "example.com",
		Assets: []Asset{
			{Key: "https://example.com", Kind: "url", State: "confirmed"},
			{Key: "example.com:443", Kind: "port", State: "reachable"},
			{Key: "https://example.com/openapi.json", Kind: "url", State: "reachable"},
			{Key: "api.example.com:8443", Kind: "port", State: "reachable"},
			{Key: "api.example.com", Kind: "host", State: "passive"},
		},
		Sightings: []Sighting{
			{ID: "s-url", AssetKey: "https://example.com", Source: "响应指纹观察", At: at, Method: "GET", Excerpt: `{"name":"nginx","type":"server"}`},
			{ID: "s-port", AssetKey: "example.com:443", Source: "端口观察", At: at.Add(time.Minute), Method: "只读连接", Excerpt: `{"port":443,"open":true}`},
			{ID: "s-path", AssetKey: "https://example.com/openapi.json", Source: "HTTP 路径观察", At: at.Add(2 * time.Minute), Method: "GET", Excerpt: `{"path":"/openapi.json","status":200}`},
			{ID: "s-api-port", AssetKey: "api.example.com:8443", Source: "端口观察", At: at.Add(3 * time.Minute), Method: "只读连接", Excerpt: `{"port":8443,"open":true}`},
			{ID: "s-host", AssetKey: "api.example.com", Source: "子域 / 存活验证", At: at.Add(4 * time.Minute), Method: "DNS / GET", Excerpt: `{"host":"api.example.com","alive":false}`},
		},
	}

	scope := mustExportKaraScope(t, ledger, now)
	want := []string{"api.example.com", "api.example.com:8443", "example.com:443"}
	got := scopeAssetKeys(scope)
	if len(got) != len(want) {
		t.Fatalf("资产键 = %v，期望 %v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("排序不稳定：资产键 = %v，期望 %v", got, want)
		}
	}

	merged := scopeAssetByKey(t, scope, "example.com:443")
	if merged.Host != "example.com" {
		t.Fatalf("host = %q", merged.Host)
	}
	if merged.Port == nil || *merged.Port != 443 {
		t.Fatalf("port = %v，期望 443", merged.Port)
	}
	if merged.Protocol != "https" {
		t.Fatalf("protocol = %q，期望 https（来自真实 url 目击）", merged.Protocol)
	}
	if strings.Join(merged.EvidenceIDs, ",") != "s-path,s-port,s-url" {
		t.Fatalf("evidence_ids = %v，期望合并三条目击", merged.EvidenceIDs)
	}
	if merged.FirstSeen == nil || !merged.FirstSeen.Equal(at) {
		t.Fatalf("first_seen = %v，期望 %s", merged.FirstSeen, at)
	}
	if merged.LastSeen == nil || !merged.LastSeen.Equal(at.Add(2*time.Minute)) {
		t.Fatalf("last_seen = %v，期望 %s", merged.LastSeen, at.Add(2*time.Minute))
	}
	if len(merged.Fingerprint) != 1 || merged.Fingerprint[0].Name != "nginx" {
		t.Fatalf("fingerprint = %+v，期望 nginx", merged.Fingerprint)
	}
	if merged.EvidenceState != KaraEvidenceObserved || merged.ChangeKind != ChangeObserved {
		t.Fatalf("evidence_state/change_kind = %q/%q", merged.EvidenceState, merged.ChangeKind)
	}

	hostOnly := scopeAssetByKey(t, scope, "api.example.com")
	if hostOnly.Port != nil {
		t.Fatalf("纯 host 资产 port 应为 null，实得 %d", *hostOnly.Port)
	}
	if hostOnly.Protocol != KaraProtocolUnknown {
		t.Fatalf("纯 host 资产 protocol = %q，期望 unknown", hostOnly.Protocol)
	}
	portOnly := scopeAssetByKey(t, scope, "api.example.com:8443")
	if portOnly.Protocol != "tcp" {
		t.Fatalf("端口资产 protocol = %q，期望 tcp", portOnly.Protocol)
	}
	if portOnly.Port == nil || *portOnly.Port != 8443 {
		t.Fatalf("端口资产 port = %v", portOnly.Port)
	}
}

// 3. 重复目击：同一 Sighting ID 重复出现只算一次；first/last 取真实最小/最大时间。
func TestKaraScopeExportRepeatedSightingsDedupeAndTimestampRange(t *testing.T) {
	now := karaScopeTestNow()
	early := now.Add(-5 * time.Hour)
	mid := now.Add(-3 * time.Hour)
	late := now.Add(-1 * time.Hour)
	ledger := &Ledger{
		Root:   "example.com",
		Assets: []Asset{{Key: "a.example.com:443", Kind: "port", State: "reachable"}},
		Sightings: []Sighting{
			{ID: "s-mid", AssetKey: "a.example.com:443", Source: "端口观察", At: mid},
			{ID: "s-late", AssetKey: "a.example.com:443", Source: "端口观察", At: late},
			{ID: "s-mid", AssetKey: "a.example.com:443", Source: "端口观察", At: mid},
			{ID: "s-early", AssetKey: "a.example.com:443", Source: "端口观察", At: early},
			{ID: "s-late", AssetKey: "a.example.com:443", Source: "端口观察", At: late},
		},
	}

	scope := mustExportKaraScope(t, ledger, now)
	asset := scopeAssetByKey(t, scope, "a.example.com:443")
	if strings.Join(asset.EvidenceIDs, ",") != "s-early,s-late,s-mid" {
		t.Fatalf("evidence_ids = %v，期望去重并排序", asset.EvidenceIDs)
	}
	if len(asset.EvidenceIDs) != 3 {
		t.Fatalf("重复目击必须去重，实得 %d 条", len(asset.EvidenceIDs))
	}
	if asset.FirstSeen == nil || !asset.FirstSeen.Equal(early) {
		t.Fatalf("first_seen = %v，期望 %s", asset.FirstSeen, early)
	}
	if asset.LastSeen == nil || !asset.LastSeen.Equal(late) {
		t.Fatalf("last_seen = %v，期望 %s", asset.LastSeen, late)
	}
}

// 4. 缺证据：不丢资产、不伪造时间/证据，显式 unknown 并保留原因。
func TestKaraScopeExportMissingEvidenceStaysUnknown(t *testing.T) {
	now := karaScopeTestNow()
	ledger := &Ledger{
		Root: "example.com",
		Assets: []Asset{{
			Key: "ghost.example.com:8080", Kind: "port", State: "reachable",
			FirstHeard: now.Add(-48 * time.Hour), LastHeard: now.Add(-47 * time.Hour),
			SightingIDs: []string{"s-missing"},
		}},
		Sightings: []Sighting{
			// 目击存在但 ID 为空：不能作为证据引用。
			{ID: "", AssetKey: "ghost.example.com:8080", Source: "端口观察", At: now.Add(-48 * time.Hour)},
		},
	}

	scope := mustExportKaraScope(t, ledger, now)
	asset := scopeAssetByKey(t, scope, "ghost.example.com:8080")
	if len(asset.EvidenceIDs) != 0 {
		t.Fatalf("缺证据资产 evidence_ids 应为空，实得 %v", asset.EvidenceIDs)
	}
	if asset.FirstSeen != nil || asset.LastSeen != nil {
		t.Fatalf("缺证据资产时间必须为 null，实得 first=%v last=%v", asset.FirstSeen, asset.LastSeen)
	}
	if asset.EvidenceState != KaraEvidenceUnknown {
		t.Fatalf("evidence_state = %q，期望 unknown", asset.EvidenceState)
	}
	if asset.MissingReason != KaraMissingNoSighting {
		t.Fatalf("missing_reason = %q，期望 %q", asset.MissingReason, KaraMissingNoSighting)
	}
	if asset.ChangeKind != ChangeUnknown {
		t.Fatalf("缺证据资产 change_kind = %q，期望 unknown", asset.ChangeKind)
	}
	if asset.Protocol != "tcp" {
		t.Fatalf("端口资产 protocol = %q，期望 tcp（来自资产类型）", asset.Protocol)
	}

	raw, err := json.Marshal(scope)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	var decoded struct {
		Assets []map[string]json.RawMessage `json:"assets"`
	}
	if err := json.Unmarshal(raw, &decoded); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if len(decoded.Assets) != 1 {
		t.Fatalf("assets = %d", len(decoded.Assets))
	}
	for _, field := range []string{"first_seen", "last_seen"} {
		if string(decoded.Assets[0][field]) != "null" {
			t.Fatalf("%s 应序列化为 null，实得 %s", field, decoded.Assets[0][field])
		}
	}
	if string(decoded.Assets[0]["port"]) != "8080" {
		t.Fatalf("port 来自资产键本身，应为 8080，实得 %s", decoded.Assets[0]["port"])
	}
	if string(decoded.Assets[0]["evidence_ids"]) != "[]" {
		t.Fatalf("evidence_ids 应序列化为 []，实得 %s", decoded.Assets[0]["evidence_ids"])
	}
	if string(decoded.Assets[0]["fingerprint"]) != "[]" {
		t.Fatalf("fingerprint 应序列化为 []，实得 %s", decoded.Assets[0]["fingerprint"])
	}
}

// 5. 新增 / 消失 / 漂移：change_kind 来自带有效目击引用的最新 Drift。
func TestKaraScopeExportMapsNewDisappearedAndDrift(t *testing.T) {
	now := karaScopeTestNow()
	at := now.Add(-time.Hour)
	ledger := &Ledger{
		Root: "example.com",
		Assets: []Asset{
			{Key: "new.example.com:443", Kind: "port", State: "reachable"},
			{Key: "gone.example.com:443", Kind: "port", State: "passive"},
			{Key: "drift.example.com:443", Kind: "port", State: "reachable"},
			{Key: "invalid-drift.example.com:443", Kind: "port", State: "reachable"},
		},
		Sightings: []Sighting{
			{ID: "s-new", AssetKey: "new.example.com:443", Source: "端口观察", At: at},
			{ID: "s-gone", AssetKey: "gone.example.com:443", Source: "端口观察", At: at},
			{ID: "s-drift", AssetKey: "drift.example.com:443", Source: "端口观察", At: at},
			{ID: "s-invalid", AssetKey: "invalid-drift.example.com:443", Source: "端口观察", At: at},
		},
		Drifts: []Drift{
			{ID: "d-new", Kind: "新增资产", AssetKey: "new.example.com:443", At: at, Evidence: []string{"s-new"}},
			{ID: "d-gone", Kind: "资产消失", AssetKey: "gone.example.com:443", At: at, Evidence: []string{"s-gone"}},
			{ID: "d-drift", Kind: "状态变化", AssetKey: "drift.example.com:443", FromState: "passive", ToState: "reachable", At: at, Evidence: []string{"s-drift"}},
			// 引用不存在的目击：不能当作变化证据。
			{ID: "d-invalid", Kind: "状态变化", AssetKey: "invalid-drift.example.com:443", At: at, Evidence: []string{"s-not-there"}},
		},
	}

	scope := mustExportKaraScope(t, ledger, now)
	cases := map[string]string{
		"new.example.com:443":           ChangeNew,
		"gone.example.com:443":          ChangeDisappeared,
		"drift.example.com:443":         ChangeChanged,
		"invalid-drift.example.com:443": ChangeObserved,
	}
	for key, want := range cases {
		asset := scopeAssetByKey(t, scope, key)
		if asset.ChangeKind != want {
			t.Fatalf("%s change_kind = %q，期望 %q", key, asset.ChangeKind, want)
		}
	}
	if asset := scopeAssetByKey(t, scope, "invalid-drift.example.com:443"); asset.EvidenceState != KaraEvidenceObserved {
		t.Fatalf("无效 drift 不能抹掉真实目击: %+v", asset)
	}
}

// 6. 指纹只来自真实目击 excerpt，去重并稳定排序。
func TestKaraScopeExportFingerprintsFromSightings(t *testing.T) {
	now := karaScopeTestNow()
	at := now.Add(-time.Hour)
	ledger := &Ledger{
		Root:   "example.com",
		Assets: []Asset{{Key: "https://example.com", Kind: "url", State: "confirmed"}},
		Sightings: []Sighting{
			{ID: "s-1", AssetKey: "https://example.com", Source: "响应指纹观察", At: at, Method: "GET", Excerpt: `{"name":"nginx","type":"server"}`},
			{ID: "s-2", AssetKey: "https://example.com", Source: "响应指纹观察", At: at, Method: "GET", Excerpt: `{"name":"nginx","type":"server"}`},
			{ID: "s-3", AssetKey: "https://example.com", Source: "响应指纹观察", At: at, Method: "GET", Excerpt: `{"name":"bootstrap","type":"framework"}`},
			// 非指纹来源的 excerpt 不能被误读成指纹。
			{ID: "s-4", AssetKey: "https://example.com", Source: "API 观察", At: at, Method: "GET", Excerpt: `{"name":"fake","type":"framework"}`},
		},
	}

	scope := mustExportKaraScope(t, ledger, now)
	asset := scopeAssetByKey(t, scope, "example.com:443")
	if len(asset.Fingerprint) != 2 {
		t.Fatalf("fingerprint = %+v，期望 2 条去重指纹", asset.Fingerprint)
	}
	if asset.Fingerprint[0].Name != "bootstrap" || asset.Fingerprint[1].Name != "nginx" {
		t.Fatalf("fingerprint 排序 = %+v", asset.Fingerprint)
	}
}

// 7. 相同事实在任意输入顺序下都产生逐字节一致的 JSON。
func TestKaraScopeExportStableJSON(t *testing.T) {
	now := karaScopeTestNow()
	at := now.Add(-time.Hour)
	build := func(reverse bool) *Ledger {
		assets := []Asset{
			{Key: "b.example.com:443", Kind: "port", State: "reachable"},
			{Key: "https://a.example.com", Kind: "url", State: "confirmed"},
			{Key: "a.example.com:443", Kind: "port", State: "reachable"},
		}
		sightings := []Sighting{
			{ID: "s-b", AssetKey: "b.example.com:443", Source: "端口观察", At: at},
			{ID: "s-a-url", AssetKey: "https://a.example.com", Source: "响应指纹观察", At: at.Add(time.Minute), Excerpt: `{"name":"nginx","type":"server"}`},
			{ID: "s-a-port", AssetKey: "a.example.com:443", Source: "端口观察", At: at},
		}
		if reverse {
			for i, j := 0, len(assets)-1; i < j; i, j = i+1, j-1 {
				assets[i], assets[j] = assets[j], assets[i]
			}
			for i, j := 0, len(sightings)-1; i < j; i, j = i+1, j-1 {
				sightings[i], sightings[j] = sightings[j], sightings[i]
			}
		}
		return &Ledger{Root: "example.com", Assets: assets, Sightings: sightings}
	}

	forward, err := json.Marshal(mustExportKaraScope(t, build(false), now))
	if err != nil {
		t.Fatalf("marshal forward: %v", err)
	}
	reverse, err := json.Marshal(mustExportKaraScope(t, build(true), now))
	if err != nil {
		t.Fatalf("marshal reverse: %v", err)
	}
	if !bytes.Equal(forward, reverse) {
		t.Fatalf("输入顺序改变了 JSON:\nforward=%s\nreverse=%s", forward, reverse)
	}
	again, err := json.Marshal(mustExportKaraScope(t, build(false), now))
	if err != nil {
		t.Fatalf("marshal again: %v", err)
	}
	if !bytes.Equal(forward, again) {
		t.Fatalf("重复导出 JSON 不稳定:\nfirst=%s\nagain=%s", forward, again)
	}
}

// 8. generated_at 必须由调用方显式给出，零值直接拒绝。
func TestKaraScopeExportRejectsZeroNow(t *testing.T) {
	if _, err := ExportKaraScope(LedgerSnapshot{}, time.Time{}); err == nil {
		t.Fatal("零值 now 应被拒绝，不能悄悄用 time.Now() 顶替")
	}
}

// 9. 导出不修改账本：前后快照一致，重复导出结果一致。
func TestKaraScopeExportDoesNotMutateLedger(t *testing.T) {
	now := karaScopeTestNow()
	ledger := &Ledger{Root: "example.com"}
	ledger.RecordResult("run-1", t.TempDir(), &Result{
		Target: "example.com",
		Base:   "https://example.com",
		Ports:  []portscan.Row{{Port: 443, Open: true, Service: "HTTPS"}},
		Subs:   []subdomain.VerifyRow{{Host: "api.example.com", Alive: true}},
		Finger: []fingerprint.Hit{{Name: "nginx", Type: "server"}},
	}, now.Add(-time.Hour))

	before, err := json.Marshal(ledger.Snapshot())
	if err != nil {
		t.Fatalf("snapshot before: %v", err)
	}
	first, err := ExportKaraScopeFromLedger(ledger, now)
	if err != nil {
		t.Fatalf("first export: %v", err)
	}
	second, err := ExportKaraScopeFromLedger(ledger, now)
	if err != nil {
		t.Fatalf("second export: %v", err)
	}
	after, err := json.Marshal(ledger.Snapshot())
	if err != nil {
		t.Fatalf("snapshot after: %v", err)
	}
	if !bytes.Equal(before, after) {
		t.Fatal("导出改了账本快照")
	}
	firstJSON, _ := json.Marshal(first)
	secondJSON, _ := json.Marshal(second)
	if !bytes.Equal(firstJSON, secondJSON) {
		t.Fatal("重复导出结果不一致")
	}
	if len(ledger.Answers) != 1 {
		t.Fatalf("导出不应追加 Answer，实得 %d", len(ledger.Answers))
	}
}

// 10. 走真实 RecordResult 结构的端到端：子域/端口/指纹/路径都归并到 host:port。
func TestKaraScopeExportFromRecordResultLedger(t *testing.T) {
	now := karaScopeTestNow()
	at := now.Add(-time.Hour)
	out := t.TempDir()
	ledger := &Ledger{Root: "example.com"}
	ledger.RecordResult("run-1", out, &Result{
		Target: "example.com",
		Base:   "https://example.com",
		Subs: []subdomain.VerifyRow{
			{Host: "passive.example.com", Alive: false},
			{Host: "127.0.0.1:18080", Alive: true},
		},
		Ports:  []portscan.Row{{Port: 443, Open: true, Service: "HTTPS"}},
		Finger: []fingerprint.Hit{{Name: "nginx", Type: "server"}},
		Paths:  []paths.Row{{Path: "/openapi.json", Status: 200}},
	}, at)

	scope := mustExportKaraScope(t, ledger, now)
	merged := scopeAssetByKey(t, scope, "example.com:443")
	if merged.Protocol != "https" || len(merged.Fingerprint) != 1 || merged.Fingerprint[0].Name != "nginx" {
		t.Fatalf("example.com:443 归并结果不对: %+v", merged)
	}
	if len(merged.EvidenceIDs) < 3 {
		t.Fatalf("端口/指纹/路径目击都应并入 evidence_ids，实得 %v", merged.EvidenceIDs)
	}
	if merged.FirstSeen == nil || !merged.FirstSeen.Equal(at) || merged.LastSeen == nil || !merged.LastSeen.Equal(at) {
		t.Fatalf("first/last 应来自真实目击时间 %s，实得 %v/%v", at, merged.FirstSeen, merged.LastSeen)
	}
	if asset := scopeAssetByKey(t, scope, "passive.example.com"); asset.Port != nil || asset.Protocol != KaraProtocolUnknown {
		t.Fatalf("被动子域资产不应带端口/协议: %+v", asset)
	}
	if asset := scopeAssetByKey(t, scope, "127.0.0.1:18080"); asset.Port == nil || *asset.Port != 18080 {
		t.Fatalf("带端口的子域目击应拆成 host:port: %+v", asset)
	}

	// 第二轮：状态从 reachable 变 confirmed，必须落成带真实目击引用的漂移。
	ledger.RecordResult("run-2", out, &Result{Target: "example.com"}, at.Add(30*time.Minute))
	scope = mustExportKaraScope(t, ledger, now)
	if asset := scopeAssetByKey(t, scope, "example.com:443"); asset.ChangeKind != ChangeObserved {
		// 第二轮只有端口/URL 资产被重记，drift 仅在同 key 状态真的变化时出现；
		// 这里断言的是“没变就不编造变化”。
		t.Fatalf("未变化资产 change_kind = %q，期望 observed", asset.ChangeKind)
	}
}

// 11. 空账本仍然输出合法结构，assets 是 [] 而不是 null。
func TestKaraScopeExportEmptyLedger(t *testing.T) {
	scope := mustExportKaraScope(t, &Ledger{}, karaScopeTestNow())
	raw, err := json.Marshal(scope)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	if !bytes.Contains(raw, []byte(`"assets":[]`)) {
		t.Fatalf("空账本 assets 必须是 []，实得 %s", raw)
	}
	if scope.Schema != "kara.asset-scope/v1" || scope.DataNature != KaraScopeDataNature {
		t.Fatalf("空账本 schema/data_nature 不对: %+v", scope)
	}
}

// 12. 临时 ledger 文件 fixture：saveLedger → loadLedger → 导出 → JSON 回读。
func TestKaraScopeExportFixtureFileRoundTrip(t *testing.T) {
	now := karaScopeTestNow()
	at := now.Add(-time.Hour)
	dir := t.TempDir()
	ledgerFile := filepath.Join(dir, ".ledger")
	ledger := &Ledger{Root: "example.com"}
	ledger.RecordResult("run-fixture", dir, &Result{
		Target: "example.com",
		Base:   "https://example.com",
		Ports:  []portscan.Row{{Port: 443, Open: true, Service: "HTTPS"}},
		Finger: []fingerprint.Hit{{Name: "nginx", Type: "server"}},
	}, at)
	if err := saveLedger(ledgerFile, ledger); err != nil {
		t.Fatalf("saveLedger: %v", err)
	}
	loaded, err := loadLedger(ledgerFile, "example.com")
	if err != nil {
		t.Fatalf("loadLedger: %v", err)
	}
	scope, err := ExportKaraScope(NewLedgerSnapshot(loaded), now)
	if err != nil {
		t.Fatalf("ExportKaraScope: %v", err)
	}
	data, err := json.MarshalIndent(scope, "", "  ")
	if err != nil {
		t.Fatalf("marshal indent: %v", err)
	}
	exportPath := filepath.Join(dir, "kara-scope.json")
	if err := os.WriteFile(exportPath, data, 0o600); err != nil {
		t.Fatalf("write export: %v", err)
	}
	readBack, err := os.ReadFile(exportPath)
	if err != nil {
		t.Fatalf("read export: %v", err)
	}
	var parsed struct {
		Schema      string `json:"schema"`
		DataNature  string `json:"data_nature"`
		GeneratedAt string `json:"generated_at"`
		Assets      []struct {
			AssetKey    string   `json:"asset_key"`
			Host        string   `json:"host"`
			Port        *int     `json:"port"`
			Protocol    string   `json:"protocol"`
			EvidenceIDs []string `json:"evidence_ids"`
			FirstSeen   *string  `json:"first_seen"`
			LastSeen    *string  `json:"last_seen"`
		} `json:"assets"`
	}
	if err := json.Unmarshal(readBack, &parsed); err != nil {
		t.Fatalf("回读解析失败: %v", err)
	}
	if parsed.Schema != "kara.asset-scope/v1" || parsed.DataNature != KaraScopeDataNature || parsed.GeneratedAt == "" {
		t.Fatalf("回读顶层字段不对: %+v", parsed)
	}
	if len(parsed.Assets) != 1 || parsed.Assets[0].AssetKey != "example.com:443" {
		t.Fatalf("回读资产不对: %+v", parsed.Assets)
	}
	if parsed.Assets[0].Host != "example.com" || parsed.Assets[0].Port == nil || *parsed.Assets[0].Port != 443 {
		t.Fatalf("回读 host/port 不对: %+v", parsed.Assets[0])
	}
	if parsed.Assets[0].FirstSeen == nil || parsed.Assets[0].LastSeen == nil {
		t.Fatalf("回读时间缺失: %+v", parsed.Assets[0])
	}
}

// 13. 只读守门：导出实现里不得引入任何网络/外联包。
func TestKaraScopeExportHasNoOutboundImports(t *testing.T) {
	file, err := parser.ParseFile(token.NewFileSet(), "scope_export.go", nil, parser.ImportsOnly)
	if err != nil {
		t.Fatalf("parse scope_export.go: %v", err)
	}
	forbidden := map[string]bool{
		"net/http": true, "os/exec": true, "net/rpc": true,
		"database/sql": true, "plugin": true,
	}
	for _, spec := range file.Imports {
		path := strings.Trim(spec.Path.Value, `"`)
		if forbidden[path] || strings.HasPrefix(path, "net/http/") {
			t.Fatalf("scope_export.go 引入了外联包 %q", path)
		}
		if strings.Contains(path, ".") {
			t.Fatalf("scope_export.go 不应依赖第三方包: %q", path)
		}
	}
}

// 14. 跨仓契约：Diting 导出必须是 kara.asset-scope/v1 + observed_target，
// 不能再用 kara.scope/v1 冒充 Kara 的案件 scope。旧写法会被 Kara campaign
// parser 按案件 scope 校验 targets/data_nature 并拒绝。
func TestKaraScopeExportContractIsAssetScopeNotCampaignScope(t *testing.T) {
	now := karaScopeTestNow()
	ledger := &Ledger{
		Root:   "example.com",
		Assets: []Asset{{Key: "example.com:443", Kind: "port", State: "reachable"}},
		Sightings: []Sighting{
			{ID: "s-1", AssetKey: "example.com:443", Source: "端口观察", At: now.Add(-time.Hour)},
		},
	}
	scope := mustExportKaraScope(t, ledger, now)
	raw, err := json.Marshal(scope)
	if err != nil {
		t.Fatalf("marshal scope: %v", err)
	}
	var top map[string]json.RawMessage
	if err := json.Unmarshal(raw, &top); err != nil {
		t.Fatalf("scope 不是 JSON 对象: %v", err)
	}
	var schema, nature string
	if err := json.Unmarshal(top["schema"], &schema); err != nil {
		t.Fatalf("schema 不是字符串: %v", err)
	}
	if err := json.Unmarshal(top["data_nature"], &nature); err != nil {
		t.Fatalf("data_nature 不是字符串: %v", err)
	}

	// Kara campaign scope 的 intake 契约（kara/vc/campaign_runner.py）：
	// schema=kara.scope/v1 时 data_nature 必须在 DATA_NATURES 且 targets 非空。
	if schema == "kara.scope/v1" {
		var targets []string
		_ = json.Unmarshal(top["targets"], &targets)
		if nature == "observed" || len(targets) == 0 {
			t.Fatalf("导出冒充 kara.scope/v1，会被 Kara campaign parser 拒绝: data_nature=%q targets=%v", nature, targets)
		}
		t.Fatal("Diting 资产导出不能使用 Kara 案件 scope 的 schema kara.scope/v1")
	}
	if schema != "kara.asset-scope/v1" {
		t.Fatalf("schema = %q，期望 kara.asset-scope/v1", schema)
	}
	if nature != "observed_target" {
		t.Fatalf("data_nature = %q，期望 observed_target", nature)
	}
	if nature == "observed" {
		t.Fatal("data_nature 不能写 observed 字面量，Kara DATA_NATURES 只有 observed_target")
	}
	validNatures := map[string]bool{
		"synthetic_lab": true, "observed_target": true, "real_target": true, "mixed": true,
	}
	if !validNatures[nature] {
		t.Fatalf("data_nature %q 不在 Kara DATA_NATURES 枚举里", nature)
	}
}

// 15. 重复 Sighting.ID：只有第一条（canonical）目击行生效；后续同 ID 行
// 不得再贡献证据/时间/指纹，也不能把证据挂到别的资产上。
func TestKaraScopeExportDuplicateSightingIDOnlyCanonicalFirstRowCounts(t *testing.T) {
	now := karaScopeTestNow()
	early := now.Add(-4 * time.Hour)
	late := now.Add(-time.Hour)
	ledger := &Ledger{
		Root: "example.com",
		Assets: []Asset{
			{Key: "a.example.com:443", Kind: "port", State: "reachable"},
			{Key: "b.example.com:443", Kind: "port", State: "reachable"},
		},
		Sightings: []Sighting{
			{ID: "s-dup", AssetKey: "a.example.com:443", Source: "响应指纹观察", At: early, Method: "GET", Excerpt: `{"name":"nginx","type":"server"}`},
			{ID: "s-dup", AssetKey: "b.example.com:443", Source: "响应指纹观察", At: late, Method: "GET", Excerpt: `{"name":"spoof","type":"server"}`},
		},
	}

	scope := mustExportKaraScope(t, ledger, now)
	canonical := scopeAssetByKey(t, scope, "a.example.com:443")
	if strings.Join(canonical.EvidenceIDs, ",") != "s-dup" {
		t.Fatalf("canonical 资产 evidence_ids = %v，期望 [s-dup]", canonical.EvidenceIDs)
	}
	if canonical.FirstSeen == nil || !canonical.FirstSeen.Equal(early) ||
		canonical.LastSeen == nil || !canonical.LastSeen.Equal(early) {
		t.Fatalf("canonical first/last = %v/%v，期望 %s（重复行时间不能撑大窗口）", canonical.FirstSeen, canonical.LastSeen, early)
	}
	if len(canonical.Fingerprint) != 1 || canonical.Fingerprint[0].Name != "nginx" {
		t.Fatalf("canonical fingerprint = %+v，期望 nginx", canonical.Fingerprint)
	}

	other := scopeAssetByKey(t, scope, "b.example.com:443")
	if len(other.EvidenceIDs) != 0 {
		t.Fatalf("重复 Sighting.ID 的后续行不能把证据挂到别的资产: %v", other.EvidenceIDs)
	}
	if other.FirstSeen != nil || other.LastSeen != nil {
		t.Fatalf("重复行不能给别的资产带时间: first=%v last=%v", other.FirstSeen, other.LastSeen)
	}
	if len(other.Fingerprint) != 0 {
		t.Fatalf("重复行不能给别的资产带指纹: %+v", other.Fingerprint)
	}
	if other.MissingReason != KaraMissingNoSighting || other.EvidenceState != KaraEvidenceUnknown {
		t.Fatalf("重复行不能给别的资产伪造证据状态: %+v", other)
	}
}

// 16. 无效 Drift（引用了不存在的目击，或引用的目击属于别的资产）不能创建资产。
func TestKaraScopeExportInvalidDriftDoesNotCreateAsset(t *testing.T) {
	now := karaScopeTestNow()
	at := now.Add(-time.Hour)
	ledger := &Ledger{
		Root:   "example.com",
		Assets: []Asset{{Key: "real.example.com:443", Kind: "port", State: "reachable"}},
		Sightings: []Sighting{
			{ID: "s-real", AssetKey: "real.example.com:443", Source: "端口观察", At: at},
		},
		Drifts: []Drift{
			{ID: "d-ghost", Kind: "状态变化", AssetKey: "ghost.example.com:443", At: at, Evidence: []string{"s-not-there"}},
			{ID: "d-other", Kind: "新增资产", AssetKey: "other.example.com:443", At: at, Evidence: []string{"s-real"}},
		},
	}

	scope := mustExportKaraScope(t, ledger, now)
	want := []string{"real.example.com:443"}
	if got := scopeAssetKeys(scope); strings.Join(got, ",") != strings.Join(want, ",") {
		t.Fatalf("资产键 = %v，期望只有 %v（无效 Drift 不能凭空创建资产）", got, want)
	}
	if real := scopeAssetByKey(t, scope, "real.example.com:443"); real.ChangeKind != ChangeObserved {
		t.Fatalf("引用别的资产的 Drift 不能算有效变化: change_kind = %q", real.ChangeKind)
	}
}

// 17. 无真实目击的 URL 资产不得从 scheme 推断 port / protocol。
func TestKaraScopeExportUnevidencedURLDoesNotInferPortOrProtocol(t *testing.T) {
	now := karaScopeTestNow()
	ledger := &Ledger{
		Root: "example.com",
		Assets: []Asset{
			{Key: "https://ghost.example.com", Kind: "url", State: "confirmed"},
			{Key: "https://ghost.example.com:8443/ui", Kind: "url", State: "confirmed"},
		},
	}

	scope := mustExportKaraScope(t, ledger, now)
	want := []string{"ghost.example.com", "ghost.example.com:8443"}
	if got := scopeAssetKeys(scope); strings.Join(got, ",") != strings.Join(want, ",") {
		t.Fatalf("资产键 = %v，期望 %v（无证据 URL 不得推出 443 端口）", got, want)
	}
	bare := scopeAssetByKey(t, scope, "ghost.example.com")
	if bare.Port != nil {
		t.Fatalf("无证据 URL 的 port 必须为 null，实得 %d", *bare.Port)
	}
	if bare.Protocol != KaraProtocolUnknown {
		t.Fatalf("无证据 URL 的 protocol = %q，期望 unknown", bare.Protocol)
	}
	explicit := scopeAssetByKey(t, scope, "ghost.example.com:8443")
	if explicit.Port == nil || *explicit.Port != 8443 {
		t.Fatalf("显式端口应保留 8443，实得 %v", explicit.Port)
	}
	if explicit.Protocol != KaraProtocolUnknown {
		t.Fatalf("无证据 URL 不得从 scheme 推 protocol = %q，期望 unknown", explicit.Protocol)
	}
}

// 18. 非法 URL / 端口不得被静默吞掉：导出必须返回 error。
func TestKaraScopeExportRejectsMalformedURLAndPort(t *testing.T) {
	now := karaScopeTestNow()
	cases := []struct {
		name string
		key  string
	}{
		{"url-nonnumeric-port", "https://example.com:abc"},
		{"url-port-out-of-range", "https://example.com:70000"},
		{"url-missing-host", "https://"},
		{"bare-host-nonnumeric-port", "example.com:notaport"},
		{"port-zero", "example.com:0"},
		{"extra-colon", "example.com:443:extra"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ledger := &Ledger{
				Root:   "example.com",
				Assets: []Asset{{Key: tc.key, Kind: "url", State: "confirmed"}},
			}
			if _, err := ExportKaraScope(NewLedgerSnapshot(ledger), now); err == nil {
				t.Fatalf("资产键 %q 是非法 URL/端口，导出应返回 error 而不是静默吞掉", tc.key)
			}
		})
	}
	t.Run("sighting-bad-url", func(t *testing.T) {
		ledger := &Ledger{
			Root: "example.com",
			Sightings: []Sighting{
				{ID: "s-bad", AssetKey: "https://example.com:abc", Source: "响应指纹观察", At: now.Add(-time.Hour)},
			},
		}
		if _, err := ExportKaraScope(NewLedgerSnapshot(ledger), now); err == nil {
			t.Fatal("目击里的非法 URL 应返回 error 而不是静默吞掉")
		}
	})
	t.Run("drift-bad-port", func(t *testing.T) {
		ledger := &Ledger{
			Root: "example.com",
			Drifts: []Drift{
				{ID: "d-bad", Kind: "状态变化", AssetKey: "example.com:70000", At: now.Add(-time.Hour)},
			},
		}
		if _, err := ExportKaraScope(NewLedgerSnapshot(ledger), now); err == nil {
			t.Fatal("Drift 里的非法端口应返回 error 而不是静默吞掉")
		}
	})
}

// 19. 同一时间戳的多条有效 Drift：胜者必须与输入顺序无关。
func TestKaraScopeExportSameTimestampDriftsAreDeterministic(t *testing.T) {
	now := karaScopeTestNow()
	at := now.Add(-time.Hour)
	cases := []struct {
		name   string
		drifts []Drift
	}{
		{
			name: "distinct-ids",
			drifts: []Drift{
				{ID: "d-b", Kind: "新增资产", AssetKey: "example.com:443", At: at, Evidence: []string{"s-1"}},
				{ID: "d-a", Kind: "资产消失", AssetKey: "example.com:443", At: at, Evidence: []string{"s-1"}},
			},
		},
		{
			name: "empty-ids",
			drifts: []Drift{
				{ID: "", Kind: "新增资产", AssetKey: "example.com:443", At: at, Evidence: []string{"s-1"}},
				{ID: "", Kind: "资产消失", AssetKey: "example.com:443", At: at, Evidence: []string{"s-1"}},
			},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			build := func(reverse bool) *Ledger {
				drifts := append([]Drift(nil), tc.drifts...)
				if reverse {
					drifts[0], drifts[1] = drifts[1], drifts[0]
				}
				return &Ledger{
					Root:   "example.com",
					Assets: []Asset{{Key: "example.com:443", Kind: "port", State: "reachable"}},
					Sightings: []Sighting{
						{ID: "s-1", AssetKey: "example.com:443", Source: "端口观察", At: at},
					},
					Drifts: drifts,
				}
			}
			forward, err := json.Marshal(mustExportKaraScope(t, build(false), now))
			if err != nil {
				t.Fatalf("marshal forward: %v", err)
			}
			reverse, err := json.Marshal(mustExportKaraScope(t, build(true), now))
			if err != nil {
				t.Fatalf("marshal reverse: %v", err)
			}
			if !bytes.Equal(forward, reverse) {
				t.Fatalf("同时间 Drift 输入顺序改变输出:\nforward=%s\nreverse=%s", forward, reverse)
			}
		})
	}
}
