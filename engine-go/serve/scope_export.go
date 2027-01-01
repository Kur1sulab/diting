package serve

import (
	"encoding/json"
	"fmt"
	"net"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"time"
)

// KaraScopeSchema is the only schema this adapter emits. It is a read-only
// asset export (kara.asset-scope/v1), distinct from Kara's campaign case
// scope (kara.scope/v1: campaign_id/profile/targets/budget/created_at).
// Emitting kara.scope/v1 here made Kara's campaign parser validate the export
// as a malformed case scope and reject it.
const KaraScopeSchema = "kara.asset-scope/v1"

// KaraScopeDataNature declares where the exported scope came from. The ledger
// only holds observations Diting itself recorded during read-only runs, so an
// export is never synthetic_lab and never a lab receipt: Kara must keep the
// two classes apart when it decides whether a campaign may import lab
// receipts. observed_target is Kara's DATA_NATURES enum value for observed
// assets; the bare literal "observed" is not a valid Kara enum value.
const KaraScopeDataNature = "observed_target"

// Explicit gap markers. Unknown values are reported, never filled in.
const (
	KaraEvidenceObserved = "observed"
	KaraEvidenceUnknown  = "unknown"

	// KaraMissingNoSighting marks an asset present in the ledger without any
	// real Sighting behind it.
	KaraMissingNoSighting = "no_valid_sighting"
	// KaraMissingNoTimestamp marks evidence that exists but carries no usable
	// observation time, so first_seen/last_seen stay null instead of "now".
	KaraMissingNoTimestamp = "no_sighting_timestamp"

	KaraProtocolUnknown = "unknown"
	KaraStateUnknown    = "unknown"
)

// LedgerSnapshot is the read-only value view of a Ledger accepted by the
// export adapter. It carries no mutex or index so it can be passed by value,
// and it is the only ledger shape ExportKaraScope reads.
type LedgerSnapshot struct {
	Root      string
	Baseline  *BaselineRef
	Runs      []LedgerRun
	Assets    []Asset
	Sightings []Sighting
	Drifts    []Drift
	Answers   []Answer
	Events    []EvidenceEvent
}

// NewLedgerSnapshot captures a Ledger under its own read lock. It never
// mutates the ledger and never writes an Answer.
func NewLedgerSnapshot(ledger *Ledger) LedgerSnapshot {
	snap := ledger.Snapshot()
	if snap == nil {
		return LedgerSnapshot{}
	}
	return LedgerSnapshot{
		Root:      snap.Root,
		Baseline:  snap.Baseline,
		Runs:      append([]LedgerRun(nil), snap.Runs...),
		Assets:    append([]Asset(nil), snap.Assets...),
		Sightings: append([]Sighting(nil), snap.Sightings...),
		Drifts:    append([]Drift(nil), snap.Drifts...),
		Answers:   append([]Answer(nil), snap.Answers...),
		Events:    append([]EvidenceEvent(nil), snap.Events...),
	}
}

// KaraScopeSnapshot is the read-only method wrapper used by callers that only
// hold a *Ledger (loaded ledger file, live job ledger).
func (l *Ledger) KaraScopeSnapshot() LedgerSnapshot {
	return NewLedgerSnapshot(l)
}

// KaraScopeFingerprint is one fingerprint hit cited by a real Sighting row.
type KaraScopeFingerprint struct {
	Name string `json:"name"`
	Type string `json:"type,omitempty"`
}

// KaraScopeAsset is one canonical host[:port] endpoint derived from the
// ledger. Unknown values stay explicit (null / "unknown" / []) and any gap
// carries a missing_reason instead of fabricated defaults.
type KaraScopeAsset struct {
	AssetKey      string                 `json:"asset_key"`
	Host          string                 `json:"host"`
	Port          *int                   `json:"port"`
	Protocol      string                 `json:"protocol"`
	Fingerprint   []KaraScopeFingerprint `json:"fingerprint"`
	EvidenceIDs   []string               `json:"evidence_ids"`
	FirstSeen     *time.Time             `json:"first_seen"`
	LastSeen      *time.Time             `json:"last_seen"`
	State         string                 `json:"state"`
	ChangeKind    string                 `json:"change_kind"`
	EvidenceState string                 `json:"evidence_state"`
	MissingReason string                 `json:"missing_reason,omitempty"`
}

// KaraScope is the read-only scope document Kara's campaign intake consumes.
type KaraScope struct {
	Schema      string           `json:"schema"`
	DataNature  string           `json:"data_nature"`
	GeneratedAt time.Time        `json:"generated_at"`
	Assets      []KaraScopeAsset `json:"assets"`
}

// karaAcc merges every ledger fact that resolves to the same host:port.
type karaAcc struct {
	host          string
	port          *int
	protocols     map[string]bool
	fingerprints  map[string]KaraScopeFingerprint
	evidence      map[string]bool
	first         time.Time
	last          time.Time
	state         string
	changeKind    string
	changeID      string
	changeRawKind string
	changeAt      time.Time
	hasChange     bool
}

// ExportKaraScope converts a ledger snapshot into the kara.asset-scope/v1
// document.
//
// It is a pure read projection: no requests, no file reads, no clock reads,
// no ledger mutation. generated_at comes only from now; asset timestamps come
// only from real Sighting rows. now must be explicit — a zero value is
// rejected instead of being replaced with time.Now().
func ExportKaraScope(input LedgerSnapshot, now time.Time) (KaraScope, error) {
	if now.IsZero() {
		return KaraScope{}, fmt.Errorf("导出 kara asset-scope 需要显式 generated_at 时间")
	}
	out := KaraScope{
		Schema:      KaraScopeSchema,
		DataNature:  KaraScopeDataNature,
		GeneratedAt: now.UTC(),
		Assets:      []KaraScopeAsset{},
	}

	// Only the first Sightings row for a given non-empty ID is canonical:
	// later rows with the same ID are ignored completely (evidence, timestamp,
	// fingerprint and asset key alike).
	sightingByID := make(map[string]Sighting, len(input.Sightings))
	canonicalSightings := make([]Sighting, 0, len(input.Sightings))
	for _, sighting := range input.Sightings {
		id := strings.TrimSpace(sighting.ID)
		if id == "" {
			continue
		}
		if _, seen := sightingByID[id]; seen {
			continue
		}
		sightingByID[id] = sighting
		canonicalSightings = append(canonicalSightings, sighting)
	}

	acc := make(map[string]*karaAcc)
	ensure := func(ep karaEndpoint, port *int, protocol string) *karaAcc {
		key := karaAssetKey(ep.host, port)
		if key == "" {
			return nil
		}
		a := acc[key]
		if a == nil {
			a = &karaAcc{
				host:         ep.host,
				port:         port,
				protocols:    map[string]bool{},
				fingerprints: map[string]KaraScopeFingerprint{},
				evidence:     map[string]bool{},
			}
			acc[key] = a
		}
		if protocol != "" {
			a.protocols[protocol] = true
		}
		return a
	}

	// Real sightings are the only source of scheme-derived protocol and
	// default-port inference.
	evidencedEndpoints := make(map[string]bool, len(canonicalSightings))
	sightingAccKey := make(map[string]string, len(canonicalSightings))
	for _, sighting := range canonicalSightings {
		id := strings.TrimSpace(sighting.ID)
		key := normalizeAssetKey(sighting.AssetKey)
		if key == "" {
			continue
		}
		ep, err := parseKaraEndpoint(key)
		if err != nil {
			return KaraScope{}, err
		}
		port := ep.explicitPort
		if port == nil && ep.defaultPort > 0 {
			p := ep.defaultPort
			port = &p
		}
		a := ensure(ep, port, ep.scheme)
		if a == nil {
			continue
		}
		accKey := karaAssetKey(ep.host, port)
		sightingAccKey[id] = accKey
		evidencedEndpoints[accKey] = true
		a.evidence[id] = true
		if at := sighting.At; !at.IsZero() {
			if a.first.IsZero() || at.Before(a.first) {
				a.first = at
			}
			if a.last.IsZero() || at.After(a.last) {
				a.last = at
			}
		}
		if fp, ok := karaFingerprintFromSighting(sighting); ok {
			a.fingerprints[fp.Name+"\x00"+fp.Type] = fp
		}
	}

	for _, asset := range input.Assets {
		key := normalizeAssetKey(asset.Key)
		if key == "" {
			continue
		}
		ep, err := parseKaraEndpoint(key)
		if err != nil {
			return KaraScope{}, err
		}
		port := ep.explicitPort
		// A URL without explicit port only lands on the scheme default port
		// when real sighting evidence already established that endpoint.
		if port == nil && ep.defaultPort > 0 {
			def := ep.defaultPort
			if evidencedEndpoints[karaAssetKey(ep.host, &def)] {
				port = &def
			}
		}
		a := acc[karaAssetKey(ep.host, port)]
		if a == nil {
			// Asset rows never contribute scheme-derived protocol or a
			// default port; unknown stays explicit until a Sighting proves it.
			a = ensure(ep, port, "")
		}
		if a == nil {
			continue
		}
		if state := strings.TrimSpace(asset.State); state != "" {
			a.state = mergeAssetState(a.state, state)
		}
		// A port observation is a plain read-only TCP connect; that is the
		// only protocol the ledger actually proves without a URL scheme.
		if strings.EqualFold(strings.TrimSpace(asset.Kind), "port") {
			a.protocols["tcp"] = true
		}
	}

	// A drift only counts when it cites a canonical Sighting of the same
	// asset that already exists; invalid drifts never create assets.
	for _, drift := range input.Drifts {
		key := normalizeAssetKey(drift.AssetKey)
		if key == "" {
			continue
		}
		if _, err := parseKaraEndpoint(key); err != nil {
			return KaraScope{}, err
		}
		targetKey := ""
		for _, rawID := range drift.Evidence {
			id := strings.TrimSpace(rawID)
			sighting, ok := sightingByID[id]
			if !ok || normalizeAssetKey(sighting.AssetKey) != key {
				continue
			}
			if accKey := sightingAccKey[id]; accKey != "" {
				targetKey = accKey
				break
			}
		}
		if targetKey == "" {
			continue
		}
		a := acc[targetKey]
		if a == nil {
			continue
		}
		driftID := strings.TrimSpace(drift.ID)
		driftKind := strings.TrimSpace(drift.Kind)
		if !karaDriftWins(drift.At, driftID, driftKind, a) {
			continue
		}
		a.hasChange = true
		a.changeAt = drift.At
		a.changeID = driftID
		a.changeRawKind = driftKind
		a.changeKind = mapDriftChangeKind(drift.Kind)
	}

	keys := make([]string, 0, len(acc))
	for key := range acc {
		keys = append(keys, key)
	}
	sort.Strings(keys)

	for _, key := range keys {
		a := acc[key]
		asset := KaraScopeAsset{
			AssetKey:      key,
			Host:          a.host,
			Port:          a.port,
			Protocol:      pickKaraProtocol(a.protocols),
			Fingerprint:   sortedKaraFingerprints(a.fingerprints),
			EvidenceIDs:   sortedStringSet(a.evidence),
			State:         a.state,
			ChangeKind:    ChangeUnknown,
			EvidenceState: KaraEvidenceUnknown,
		}
		if asset.State == "" {
			asset.State = KaraStateUnknown
		}
		if !a.first.IsZero() {
			t := a.first.UTC()
			asset.FirstSeen = &t
		}
		if !a.last.IsZero() {
			t := a.last.UTC()
			asset.LastSeen = &t
		}
		if len(asset.EvidenceIDs) == 0 {
			// No real sighting: keep the asset visible, cite nothing, and
			// report the gap instead of inventing timestamps or a change.
			asset.FirstSeen, asset.LastSeen = nil, nil
			asset.MissingReason = KaraMissingNoSighting
		} else {
			asset.EvidenceState = KaraEvidenceObserved
			if a.hasChange {
				asset.ChangeKind = a.changeKind
			} else {
				asset.ChangeKind = ChangeObserved
			}
			if asset.FirstSeen == nil {
				asset.MissingReason = KaraMissingNoTimestamp
			}
		}
		out.Assets = append(out.Assets, asset)
	}
	return out, nil
}

// ExportKaraScopeFromLedger is the convenience wrapper for callers holding a
// *Ledger (a loaded ledger file or a live job ledger).
func ExportKaraScopeFromLedger(ledger *Ledger, now time.Time) (KaraScope, error) {
	return ExportKaraScope(NewLedgerSnapshot(ledger), now)
}

// karaEndpoint is the parsed shape of a ledger asset key. explicitPort is the
// port written in the key itself; defaultPort is only the scheme default and
// is applied only when a real Sighting backs the URL.
type karaEndpoint struct {
	host         string
	explicitPort *int
	scheme       string
	defaultPort  int
}

// parseKaraEndpoint resolves a ledger asset key into host, explicit port and
// scheme. Malformed URLs or ports are reported as errors instead of being
// silently dropped.
func parseKaraEndpoint(raw string) (karaEndpoint, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return karaEndpoint{}, nil
	}
	if strings.Contains(trimmed, "://") {
		parsed, err := url.Parse(trimmed)
		if err != nil {
			return karaEndpoint{}, fmt.Errorf("非法 URL 资产键 %q: %w", trimmed, err)
		}
		scheme := strings.ToLower(strings.TrimSpace(parsed.Scheme))
		if scheme == "" {
			return karaEndpoint{}, fmt.Errorf("非法 URL 资产键 %q: 缺少 scheme", trimmed)
		}
		host := normalizeKaraHost(parsed.Hostname())
		if host == "" {
			return karaEndpoint{}, fmt.Errorf("非法 URL 资产键 %q: 缺少主机", trimmed)
		}
		if strings.HasSuffix(parsed.Host, ":") {
			return karaEndpoint{}, fmt.Errorf("非法 URL 资产键 %q: 端口为空", trimmed)
		}
		ep := karaEndpoint{host: host, scheme: scheme, defaultPort: defaultKaraPort(scheme)}
		if rawPort := parsed.Port(); rawPort != "" {
			port, err := strictKaraPort(rawPort)
			if err != nil {
				return karaEndpoint{}, fmt.Errorf("非法 URL 资产键 %q: %w", trimmed, err)
			}
			ep.explicitPort = &port
		}
		return ep, nil
	}
	if h, p, err := net.SplitHostPort(trimmed); err == nil {
		host := normalizeKaraHost(h)
		if host == "" {
			return karaEndpoint{}, fmt.Errorf("非法资产键 %q: 缺少主机", trimmed)
		}
		port, err := strictKaraPort(p)
		if err != nil {
			return karaEndpoint{}, fmt.Errorf("非法资产键 %q: %w", trimmed, err)
		}
		return karaEndpoint{host: host, explicitPort: &port}, nil
	}
	host := normalizeKaraHost(trimmed)
	if host == "" {
		return karaEndpoint{}, fmt.Errorf("非法资产键 %q", trimmed)
	}
	if strings.Contains(host, ":") && net.ParseIP(host) == nil {
		return karaEndpoint{}, fmt.Errorf("非法资产键 %q: 主机/端口无法解析", trimmed)
	}
	return karaEndpoint{host: host}, nil
}

func normalizeKaraHost(raw string) string {
	h := strings.TrimSpace(raw)
	h = strings.TrimPrefix(h, "[")
	h = strings.TrimSuffix(h, "]")
	h = strings.TrimSuffix(h, ".")
	h = strings.ToLower(h)
	if h == "" {
		return ""
	}
	if ip := net.ParseIP(h); ip != nil {
		return ip.String()
	}
	return h
}

func strictKaraPort(raw string) (int, error) {
	n, err := strconv.Atoi(strings.TrimSpace(raw))
	if err != nil {
		return 0, fmt.Errorf("端口 %q 不是数字", raw)
	}
	if n < 1 || n > 65535 {
		return 0, fmt.Errorf("端口 %d 超出 1..65535", n)
	}
	return n, nil
}

// karaDriftWins reports whether a candidate drift should replace the current
// change for an asset. Latest time wins; equal timestamps are broken by drift
// ID then raw kind so the winner is independent of input order.
func karaDriftWins(at time.Time, id, kind string, a *karaAcc) bool {
	if !a.hasChange {
		return true
	}
	if at.After(a.changeAt) {
		return true
	}
	if at.Before(a.changeAt) {
		return false
	}
	if id != a.changeID {
		return id < a.changeID
	}
	return kind < a.changeRawKind
}

func defaultKaraPort(scheme string) int {
	switch scheme {
	case "http":
		return 80
	case "https":
		return 443
	default:
		return 0
	}
}

// karaAssetKey is the stable merge key: canonical host, plus :port when the
// port is actually known.
func karaAssetKey(host string, port *int) string {
	if host == "" {
		return ""
	}
	if port != nil {
		return net.JoinHostPort(host, strconv.Itoa(*port))
	}
	return host
}

var karaProtocolPreference = []string{"https", "http", "tcp"}

func pickKaraProtocol(set map[string]bool) string {
	for _, name := range karaProtocolPreference {
		if set[name] {
			return name
		}
	}
	rest := make([]string, 0, len(set))
	for name := range set {
		if name != "" && name != KaraProtocolUnknown {
			rest = append(rest, name)
		}
	}
	sort.Strings(rest)
	if len(rest) > 0 {
		return rest[0]
	}
	return KaraProtocolUnknown
}

// karaFingerprintFromSighting reads a fingerprint only from a fingerprint
// observation whose excerpt really carries a hit; nothing is inferred from
// other rows.
func karaFingerprintFromSighting(sighting Sighting) (KaraScopeFingerprint, bool) {
	if !strings.Contains(sighting.Source, "指纹") {
		return KaraScopeFingerprint{}, false
	}
	var row struct {
		Name string `json:"name"`
		Type string `json:"type"`
	}
	if err := json.Unmarshal([]byte(sighting.Excerpt), &row); err != nil {
		return KaraScopeFingerprint{}, false
	}
	name := strings.TrimSpace(row.Name)
	if name == "" {
		return KaraScopeFingerprint{}, false
	}
	return KaraScopeFingerprint{Name: name, Type: strings.TrimSpace(row.Type)}, true
}

func sortedKaraFingerprints(set map[string]KaraScopeFingerprint) []KaraScopeFingerprint {
	out := make([]KaraScopeFingerprint, 0, len(set))
	for _, fp := range set {
		out = append(out, fp)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Name != out[j].Name {
			return out[i].Name < out[j].Name
		}
		return out[i].Type < out[j].Type
	})
	return out
}

func sortedStringSet(set map[string]bool) []string {
	out := make([]string, 0, len(set))
	for value := range set {
		out = append(out, value)
	}
	sort.Strings(out)
	return out
}
