package serve

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"
)

// Ledger 是一个主域对应的一本事实账本。它只追加运行、目击、差异和回答，
// 不提供就地修改回答或目击的接口；跨运行的聚合只从已落盘/已返回事实生成。
type Ledger struct {
	Root      string          `json:"root"`
	Baseline  *BaselineRef    `json:"baseline,omitempty"`
	Runs      []LedgerRun     `json:"runs"`
	Assets    []Asset         `json:"assets"`
	Sightings []Sighting      `json:"sightings"`
	Drifts    []Drift         `json:"drifts"`
	Answers   []Answer        `json:"answers"`
	Events    []EvidenceEvent `json:"events"`

	mu         sync.RWMutex
	assetIndex map[string]int
}

// EvidenceEvent 是一次 job 终态的可复核账本事件。ArtifactPath 指向
// job 产出的规范化证据文件，ArtifactSHA256 用于读回校验，不能由前端改写。
type EvidenceEvent struct {
	ID             string    `json:"id"`
	JobID          string    `json:"job_id"`
	Target         string    `json:"target"`
	Status         string    `json:"status"`
	Timestamp      time.Time `json:"timestamp"`
	ArtifactPath   string    `json:"artifact_path"`
	ArtifactSHA256 string    `json:"artifact_sha256"`
}

// AnswerLayers 是答复卡三层数字的唯一数据源。
type AnswerLayers struct {
	Confirmed int `json:"confirmed"`
	Reachable int `json:"reachable"`
	Passive   int `json:"passive"`
}

// BaselineRef 记录旧 Excel/CSV 线索的引用，不把历史行自动当作现网资产。
type BaselineRef struct {
	Path       string    `json:"path"`
	LoadedAt   time.Time `json:"loaded_at"`
	EntryCount int       `json:"entry_count"`
	Entries    []string  `json:"entries,omitempty"`
}

// LedgerRun 是一次观察窗口的摘要。
type LedgerRun struct {
	ID           string    `json:"id"`
	At           time.Time `json:"at"`
	Target       string    `json:"target"`
	EvidencePath string    `json:"evidence_path,omitempty"`
	AssetKeys    []string  `json:"asset_keys"`
}

// Asset 是一个对外入口：域名、IP:端口或 URL。
type Asset struct {
	Key         string    `json:"key"`
	Kind        string    `json:"kind"`
	InBaseline  bool      `json:"in_baseline"`
	State       string    `json:"state"`
	FirstHeard  time.Time `json:"first_heard"`
	LastHeard   time.Time `json:"last_heard"`
	Owner       string    `json:"owner,omitempty"`
	SightingIDs []string  `json:"sighting_ids"`
	LastRunID   string    `json:"-"`
}

// Sighting 是所有数字的证据单元：某个源在某个时刻听到某个资产。
type Sighting struct {
	ID           string    `json:"id"`
	AssetKey     string    `json:"asset_key"`
	Source       string    `json:"source"`
	At           time.Time `json:"at"`
	Method       string    `json:"method"`
	Excerpt      string    `json:"excerpt,omitempty"`
	EvidencePath string    `json:"evidence_path,omitempty"`
}

// Drift 是两个运行时点之间的一条变化。Evidence 始终指向目击 ID。
type Drift struct {
	ID        string    `json:"id"`
	Kind      string    `json:"kind"`
	AssetKey  string    `json:"asset_key"`
	FromState string    `json:"from_state,omitempty"`
	ToState   string    `json:"to_state,omitempty"`
	At        time.Time `json:"at"`
	Evidence  []string  `json:"evidence"`
}

// Answer 是每次运行生成的不可编辑回答快照。重新生成只追加新对象，不覆盖旧回答。
type Answer struct {
	ID        string        `json:"id"`
	Sentence  string        `json:"sentence"`
	Range     [2]int        `json:"range"`
	Grade     string        `json:"grade"`
	Layers    AnswerLayers  `json:"layers"`
	Receipt   AnswerReceipt `json:"receipt"`
	CreatedAt time.Time     `json:"created_at"`
}

// AnswerReceipt 是答复的只读回执；Writes 恒为 0 表示目标侧没有写操作。
type AnswerReceipt struct {
	Requests    int  `json:"requests"`
	Writes      int  `json:"writes"`
	ReadOnly    bool `json:"read_only"`
	SourceCount int  `json:"source_count"`
}

// Snapshot 返回不带内部锁和索引的稳定 JSON 快照。
func (l *Ledger) Snapshot() *Ledger {
	if l == nil {
		return nil
	}
	l.mu.RLock()
	defer l.mu.RUnlock()
	out := &Ledger{Root: l.Root, Baseline: l.Baseline}
	if l.Baseline != nil {
		baseline := *l.Baseline
		baseline.Entries = append([]string(nil), l.Baseline.Entries...)
		out.Baseline = &baseline
	}
	out.Runs = append([]LedgerRun(nil), l.Runs...)
	out.Assets = append([]Asset(nil), l.Assets...)
	out.Sightings = append([]Sighting(nil), l.Sightings...)
	out.Drifts = append([]Drift(nil), l.Drifts...)
	out.Answers = append([]Answer(nil), l.Answers...)
	out.Events = append([]EvidenceEvent(nil), l.Events...)
	for i := range out.Runs {
		out.Runs[i].AssetKeys = append([]string(nil), out.Runs[i].AssetKeys...)
	}
	for i := range out.Assets {
		out.Assets[i].SightingIDs = append([]string(nil), out.Assets[i].SightingIDs...)
	}
	for i := range out.Drifts {
		out.Drifts[i].Evidence = append([]string(nil), out.Drifts[i].Evidence...)
	}
	return out
}

// LatestAnswer 返回最新回答的副本。
func (l *Ledger) LatestAnswer() *Answer {
	if l == nil {
		return nil
	}
	l.mu.RLock()
	defer l.mu.RUnlock()
	if len(l.Answers) == 0 {
		return nil
	}
	a := l.Answers[len(l.Answers)-1]
	return &a
}

// RegenerateLatest 重新生成回答但不接受文案/数字输入，旧回答仍保留。
func (l *Ledger) RegenerateLatest(now time.Time) *Answer {
	if l == nil {
		return nil
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if len(l.Answers) == 0 {
		return nil
	}
	a := l.Answers[len(l.Answers)-1]
	a.ID = fmt.Sprintf("%s-r%d", a.ID, len(l.Answers)+1)
	a.CreatedAt = now
	l.Answers = append(l.Answers, a)
	return &a
}

// RecordResult 把一次真实结果转成五对象账本，并生成不可编辑回答。
func (l *Ledger) RecordResult(runID, evidencePath string, result *Result, at time.Time) {
	if l == nil || result == nil {
		return
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.assetIndex == nil {
		l.assetIndex = make(map[string]int, len(l.Assets))
		for i := range l.Assets {
			l.assetIndex[l.Assets[i].Key] = i
		}
	}
	previousRunCount := len(l.Runs)
	run := LedgerRun{ID: runID, At: at, Target: result.Target, EvidencePath: evidencePath}
	seen := make(map[string]struct{})
	add := func(key, kind, state, source, method string, raw any, file string) {
		key = normalizeAssetKey(key)
		if key == "" {
			return
		}
		if _, ok := seen[key]; !ok {
			seen[key] = struct{}{}
			run.AssetKeys = append(run.AssetKeys, key)
		}
		idx, exists := l.assetIndex[key]
		if !exists {
			idx = len(l.Assets)
			l.assetIndex[key] = idx
			l.Assets = append(l.Assets, Asset{
				Key: key, Kind: kind, State: state, FirstHeard: at, LastHeard: at,
				SightingIDs: []string{}, LastRunID: runID,
			})
		} else {
			asset := &l.Assets[idx]
			oldState, oldRun := asset.State, asset.LastRunID
			asset.LastHeard = at
			asset.State = mergeAssetState(asset.State, state)
			asset.LastRunID = runID
			if previousRunCount > 0 && oldRun != "" && oldRun != runID && oldState != asset.State {
				l.Drifts = append(l.Drifts, Drift{
					ID:   fmt.Sprintf("%s-drift-%d", runID, len(l.Drifts)+1),
					Kind: "状态变化", AssetKey: key, FromState: oldState, ToState: asset.State,
					At:       at,
					Evidence: append([]string(nil), asset.SightingIDs...),
				})
			}
		}
		sightingID := fmt.Sprintf("%s-sighting-%d", runID, len(l.Sightings)+1)
		excerpt := jsonExcerpt(raw)
		l.Sightings = append(l.Sightings, Sighting{
			ID: sightingID, AssetKey: key, Source: source, At: at,
			Method: method, Excerpt: excerpt, EvidencePath: evidencePathFor(evidencePath, file),
		})
		asset := &l.Assets[idx]
		asset.SightingIDs = append(asset.SightingIDs, sightingID)
	}

	for _, row := range result.Subs {
		state := "passive"
		if row.Alive || row.HTTP.Status > 0 {
			state = "reachable"
		}
		add(row.Host, "host", state, "子域 / 存活验证", "DNS / GET", row, "subdomains_live.json")
	}
	for _, row := range result.Ports {
		state := "confirmed"
		if row.Open {
			state = "reachable"
		}
		add(fmt.Sprintf("%s:%d", result.Target, row.Port), "port", state, "端口观察", "只读连接", row, "ports.json")
	}
	for _, row := range result.Paths {
		state := "confirmed"
		if row.Status > 0 {
			state = "reachable"
		}
		add(joinAssetURL(result.Base, row.Path), "url", state, "HTTP 路径观察", "GET", row, "paths.json")
	}
	for _, row := range result.APIs {
		label := stringField(row, "url", "path", "endpoint", "name")
		if label == "" {
			label = result.Base
		}
		add(joinAssetURL(result.Base, label), "url", "reachable", "API 观察", "GET", row, "api_unauth.json")
	}
	for _, row := range result.Finger {
		key := result.Base
		if key == "" {
			key = result.Target
		}
		add(key, "url", "confirmed", "响应指纹观察", "GET", row, "fingerprint.json")
	}

	l.Runs = append(l.Runs, run)
	confirmed, reachable, passive := l.countLayersLocked()
	answer := Answer{
		ID:       fmt.Sprintf("%s-answer-%d", runID, len(l.Answers)+1),
		Sentence: fmt.Sprintf("截至 %s，已确认外部资产 %d 个，其中当前可达 %d 个；另有 %d 个仅被动线索，仍待确认。", at.Format("2006-01-02 15:04"), confirmed, reachable, passive),
		Range:    [2]int{confirmed, confirmed}, Grade: "初版",
		Layers:  AnswerLayers{Confirmed: confirmed, Reachable: reachable, Passive: passive},
		Receipt: AnswerReceipt{Writes: 0, ReadOnly: true, SourceCount: len(l.Sightings)}, CreatedAt: at,
	}
	if previousRunCount > 0 {
		answer.Grade = "核验版"
	}
	l.Answers = append(l.Answers, answer)
}

func (l *Ledger) countLayersLocked() (confirmed, reachable, passive int) {
	for _, asset := range l.Assets {
		switch asset.State {
		case "reachable":
			confirmed++
			reachable++
		case "confirmed":
			confirmed++
		case "passive":
			passive++
		}
	}
	return
}

func mergeAssetState(old, next string) string {
	if old == "reachable" || next == "reachable" {
		return "reachable"
	}
	if old == "confirmed" || next == "confirmed" {
		return "confirmed"
	}
	if old == "passive" || next == "passive" {
		return "passive"
	}
	return "unknown"
}

func normalizeAssetKey(raw string) string {
	return strings.TrimSpace(raw)
}

func joinAssetURL(base, pathValue string) string {
	if pathValue == "" {
		return base
	}
	if base == "" {
		return pathValue
	}
	if u, err := url.Parse(base); err == nil {
		if p, err := url.Parse(pathValue); err == nil {
			return u.ResolveReference(p).String()
		}
	}
	return strings.TrimRight(base, "/") + "/" + strings.TrimLeft(pathValue, "/")
}

func stringField(row map[string]any, keys ...string) string {
	for _, key := range keys {
		if value, ok := row[key]; ok && value != nil {
			if text, ok := value.(string); ok && strings.TrimSpace(text) != "" {
				return strings.TrimSpace(text)
			}
		}
	}
	return ""
}

func jsonExcerpt(value any) string {
	data, err := json.Marshal(value)
	if err != nil {
		return "原始响应无法序列化"
	}
	const max = 2048
	if len(data) > max {
		data = append(data[:max], []byte("…")...)
	}
	return string(data)
}

func evidencePathFor(out, file string) string {
	if out == "" || file == "" {
		return ""
	}
	return strings.TrimRight(out, "/") + "/" + file
}

// ledgerRoot 为当前任务建立稳定账本键；显式端口不改变主域归属。
func ledgerRoot(target string) string {
	if u, err := url.Parse(target); err == nil && u.Host != "" {
		target = u.Hostname()
	}
	if host := strings.Split(target, ":")[0]; host != "" {
		target = host
	}
	return strings.ToLower(strings.TrimSpace(target))
}

// sortedAssetKeys 供测试和报告使用，保持输出稳定。
func sortedAssetKeys(keys []string) []string {
	out := append([]string(nil), keys...)
	sort.Strings(out)
	return out
}

// ledgerPath is the durable ledger next to a run's evidence.
func ledgerPath(out string) string { return filepath.Join(out, ".ledger") }

// saveLedger writes a complete snapshot atomically so readers never see a partial JSON file.
func saveLedger(path string, ledger *Ledger) error {
	if ledger == nil {
		return fmt.Errorf("账本为空")
	}
	data, err := json.MarshalIndent(ledger.Snapshot(), "", "  ")
	if err != nil {
		return fmt.Errorf("序列化账本: %w", err)
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return fmt.Errorf("创建账本目录: %w", err)
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), ".ledger-*.tmp")
	if err != nil {
		return fmt.Errorf("创建账本临时文件: %w", err)
	}
	tmpName := tmp.Name()
	defer os.Remove(tmpName)
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("写入账本: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("关闭账本: %w", err)
	}
	if err := os.Rename(tmpName, path); err != nil {
		return fmt.Errorf("替换账本: %w", err)
	}
	return nil
}

// artifactDigest reads the exact artifact bytes and returns a lower-case SHA-256.
func artifactDigest(path string) (string, []byte, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return "", nil, fmt.Errorf("读取产物 %s: %w", path, err)
	}
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:]), data, nil
}

// appendEvidenceEvent adds one terminal event and verifies the persisted snapshot
// and referenced artifact before returning. Repeating the same event is idempotent.
func appendEvidenceEvent(path string, ledger *Ledger, event EvidenceEvent) error {
	if ledger == nil {
		return fmt.Errorf("账本为空")
	}
	if event.ID == "" || event.JobID == "" || event.Target == "" || event.Status == "" || event.ArtifactPath == "" || event.ArtifactSHA256 == "" || event.Timestamp.IsZero() {
		return fmt.Errorf("账本事件字段不完整")
	}
	digest, _, err := artifactDigest(event.ArtifactPath)
	if err != nil {
		return err
	}
	if !strings.EqualFold(digest, event.ArtifactSHA256) {
		return fmt.Errorf("产物 sha256 不匹配：want=%s got=%s", event.ArtifactSHA256, digest)
	}
	ledger.mu.Lock()
	for _, existing := range ledger.Events {
		if existing.ID == event.ID {
			if !sameEvidenceEvent(existing, event) {
				ledger.mu.Unlock()
				return fmt.Errorf("账本事件 %s 已存在但内容不同", event.ID)
			}
			ledger.mu.Unlock()
			return verifyLedgerEvent(path, event)
		}
	}
	ledger.Events = append(ledger.Events, event)
	ledger.mu.Unlock()
	if err := saveLedger(path, ledger); err != nil {
		return err
	}
	loaded, err := loadLedger(path, ledger.Root)
	if err != nil {
		return err
	}
	found := false
	for _, saved := range loaded.Events {
		if saved.ID == event.ID {
			if !sameEvidenceEvent(saved, event) {
				return fmt.Errorf("账本读回事件不一致：%s", event.ID)
			}
			found = true
			break
		}
	}
	if !found {
		return fmt.Errorf("账本读回缺少事件：%s", event.ID)
	}
	return verifyLedgerEvent(path, event)
}

func sameEvidenceEvent(a, b EvidenceEvent) bool {
	return a.ID == b.ID &&
		a.JobID == b.JobID &&
		a.Target == b.Target &&
		a.Status == b.Status &&
		a.Timestamp.Equal(b.Timestamp) &&
		a.ArtifactPath == b.ArtifactPath &&
		a.ArtifactSHA256 == b.ArtifactSHA256
}

func verifyLedgerEvent(ledgerPath string, event EvidenceEvent) error {
	loaded, err := loadLedger(ledgerPath, "")
	if err != nil {
		return err
	}
	for _, saved := range loaded.Events {
		if saved.ID == event.ID {
			if !sameEvidenceEvent(saved, event) {
				return fmt.Errorf("账本事件校验失败：%s", event.ID)
			}
			digest, _, err := artifactDigest(saved.ArtifactPath)
			if err != nil {
				return err
			}
			if !strings.EqualFold(digest, saved.ArtifactSHA256) {
				return fmt.Errorf("读回产物 sha256 不匹配：%s", saved.ArtifactPath)
			}
			return nil
		}
	}
	return fmt.Errorf("账本事件不存在：%s", event.ID)
}

// loadLedger starts an empty ledger on first run and rejects malformed evidence explicitly.
func loadLedger(path, root string) (*Ledger, error) {
	data, err := os.ReadFile(path)
	if os.IsNotExist(err) {
		return &Ledger{Root: root, Runs: []LedgerRun{}, Assets: []Asset{}, Sightings: []Sighting{}, Drifts: []Drift{}, Answers: []Answer{}, Events: []EvidenceEvent{}}, nil
	}
	if err != nil {
		return nil, fmt.Errorf("读取账本 %s: %w", path, err)
	}
	var ledger Ledger
	if err := json.Unmarshal(data, &ledger); err != nil {
		return nil, fmt.Errorf("解析账本 %s: %w", path, err)
	}
	if ledger.Root == "" {
		ledger.Root = root
	}
	if ledger.Runs == nil {
		ledger.Runs = []LedgerRun{}
	}
	if ledger.Assets == nil {
		ledger.Assets = []Asset{}
	}
	if ledger.Sightings == nil {
		ledger.Sightings = []Sighting{}
	}
	if ledger.Drifts == nil {
		ledger.Drifts = []Drift{}
	}
	if ledger.Answers == nil {
		ledger.Answers = []Answer{}
	}
	if ledger.Events == nil {
		ledger.Events = []EvidenceEvent{}
	}
	ledger.assetIndex = make(map[string]int, len(ledger.Assets))
	for i := range ledger.Assets {
		ledger.assetIndex[ledger.Assets[i].Key] = i
	}
	return &ledger, nil
}
