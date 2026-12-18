package serve

import (
	"net/http"
	"sort"
	"strings"
	"time"
)

// Jianwei display identity. The technical name (diting / DITING_* env /
// directory paths) stays compatible; only product-facing fields change.
const (
	TimelineProduct     = "jianwei"
	TimelineDisplayName = "见微"
)

// TimelineEntry is one asset aggregated from the ledger's own evidence.
// first_seen/last_seen come from real Sighting timestamps; change_kind stays
// "observed" unless a Drift carries at least one valid Sighting reference.
// evidence_ids only ever contains IDs that exist in the ledger snapshot.
type TimelineEntry struct {
	AssetKey      string    `json:"asset_key"`
	FirstSeen     time.Time `json:"first_seen"`
	LastSeen      time.Time `json:"last_seen"`
	ChangeKind    string    `json:"change_kind"`
	EvidenceIDs   []string  `json:"evidence_ids"`
	MissingReason string    `json:"missing_reason,omitempty"`
}

// ExposureTimeline is the read-time projection returned by GET /api/timeline.
type ExposureTimeline struct {
	Product     string          `json:"product"`
	GeneratedAt time.Time       `json:"generated_at"`
	Entries     []TimelineEntry `json:"entries"`
}

const (
	ChangeObserved    = "observed"
	ChangeNew         = "new"
	ChangeDisappeared = "disappeared"
	ChangeChanged     = "changed"
	ChangeUnknown     = "unknown"
	// MissingReasonNoSighting marks an asset present in the ledger without any
	// real Sighting behind it; the API reports the gap instead of inventing a
	// change or silently dropping the asset.
	MissingReasonNoSighting = "no_valid_sighting"
)

// BuildExposureTimeline derives a per-asset timeline from an existing Ledger.
// It never mutates the ledger and never writes a per-run Answer.
func BuildExposureTimeline(ledger *Ledger, generatedAt time.Time) ExposureTimeline {
	if generatedAt.IsZero() {
		generatedAt = time.Now().UTC()
	}
	out := ExposureTimeline{
		Product:     TimelineProduct,
		GeneratedAt: generatedAt,
		Entries:     []TimelineEntry{},
	}
	snap := ledger.Snapshot()
	if snap == nil {
		return out
	}

	sightingByID := make(map[string]Sighting, len(snap.Sightings))
	sightingsByAsset := make(map[string][]Sighting)
	seenSightingID := make(map[string]bool, len(snap.Sightings))
	for _, sighting := range snap.Sightings {
		id := strings.TrimSpace(sighting.ID)
		key := normalizeAssetKey(sighting.AssetKey)
		if id == "" || key == "" || seenSightingID[id] {
			continue
		}
		seenSightingID[id] = true
		sightingByID[id] = sighting
		sightingsByAsset[key] = append(sightingsByAsset[key], sighting)
	}

	assetByKey := make(map[string]Asset, len(snap.Assets))
	for _, asset := range snap.Assets {
		key := normalizeAssetKey(asset.Key)
		if key == "" {
			continue
		}
		assetByKey[key] = asset
	}

	latestDrift := make(map[string]Drift)
	latestDriftEvidence := make(map[string][]string)
	keySet := make(map[string]bool)
	for key := range sightingsByAsset {
		keySet[key] = true
	}
	for key := range assetByKey {
		keySet[key] = true
	}
	for _, drift := range snap.Drifts {
		key := normalizeAssetKey(drift.AssetKey)
		if key == "" {
			continue
		}
		keySet[key] = true
		evidence := make([]string, 0, len(drift.Evidence))
		seenEvidence := make(map[string]bool, len(drift.Evidence))
		for _, rawID := range drift.Evidence {
			id := strings.TrimSpace(rawID)
			if id == "" || seenEvidence[id] {
				continue
			}
			sighting, ok := sightingByID[id]
			if !ok || normalizeAssetKey(sighting.AssetKey) != key {
				continue
			}
			seenEvidence[id] = true
			evidence = append(evidence, id)
		}
		if len(evidence) == 0 {
			continue // A drift without a real Sighting reference is not a change.
		}
		previous, exists := latestDrift[key]
		if !exists || !drift.At.Before(previous.At) {
			latestDrift[key] = drift
			latestDriftEvidence[key] = evidence
		}
	}

	keys := make([]string, 0, len(keySet))
	for key := range keySet {
		keys = append(keys, key)
	}
	sort.Strings(keys)

	for _, key := range keys {
		asset, hasAsset := assetByKey[key]
		var first, last time.Time
		var latestSighting Sighting
		latestSet := false
		evidenceIDs := make([]string, 0)
		seenIDs := make(map[string]bool)
		for _, sighting := range sightingsByAsset[key] {
			id := strings.TrimSpace(sighting.ID)
			if id == "" || seenIDs[id] {
				continue
			}
			seenIDs[id] = true
			evidenceIDs = append(evidenceIDs, id)
			if !latestSet || !sighting.At.Before(latestSighting.At) {
				latestSighting = sighting
				latestSet = true
			}
			if sighting.At.IsZero() {
				continue
			}
			if first.IsZero() || sighting.At.Before(first) {
				first = sighting.At
			}
			if last.IsZero() || sighting.At.After(last) {
				last = sighting.At
			}
		}
		if first.IsZero() {
			first = asset.FirstHeard
		}
		if last.IsZero() {
			last = asset.LastHeard
		}

		entry := TimelineEntry{
			AssetKey:   key,
			FirstSeen:  first,
			LastSeen:   last,
			ChangeKind: ChangeObserved,
		}
		if drift, ok := latestDrift[key]; ok {
			entry.ChangeKind = mapDriftChangeKind(drift.Kind)
			changeIDs := make([]string, 0, len(latestDriftEvidence[key])+2)
			used := make(map[string]bool)
			if driftID := strings.TrimSpace(drift.ID); driftID != "" {
				changeIDs = append(changeIDs, driftID)
				used[driftID] = true
			}
			for _, id := range latestDriftEvidence[key] {
				if !used[id] {
					changeIDs = append(changeIDs, id)
					used[id] = true
				}
			}
			// RecordResult creates the Drift before appending the Sighting from
			// the same run; the triggering Sighting is therefore not in
			// Drift.Evidence. Cite the latest real Sighting as well so a change
			// always points at both the old evidence and what triggered it.
			if latestSet {
				if id := strings.TrimSpace(latestSighting.ID); id != "" && !used[id] {
					changeIDs = append(changeIDs, id)
					used[id] = true
				}
			}
			entry.EvidenceIDs = changeIDs
		} else {
			entry.EvidenceIDs = evidenceIDs
		}
		if len(entry.EvidenceIDs) == 0 {
			if !hasAsset {
				continue
			}
			// Asset exists, but no real Sighting backs it: surface the gap
			// explicitly instead of fabricating observed/new/changed.
			entry.ChangeKind = ChangeUnknown
			entry.MissingReason = MissingReasonNoSighting
			entry.EvidenceIDs = []string{}
		}
		out.Entries = append(out.Entries, entry)
	}
	return out
}

// ExposureTimeline is the read-only method wrapper used by the HTTP handler.
func (l *Ledger) ExposureTimeline(generatedAt time.Time) ExposureTimeline {
	return BuildExposureTimeline(l, generatedAt)
}

func mapDriftChangeKind(kind string) string {
	switch strings.ToLower(strings.TrimSpace(kind)) {
	case "new", "appeared", "added", "新增", "新增资产", "首次出现":
		return ChangeNew
	case "disappeared", "missing", "removed", "gone", "消失", "资产消失", "不再出现":
		return ChangeDisappeared
	case "changed", "change", "state_change", "drift", "状态变化", "状态变更":
		return ChangeChanged
	default:
		return ChangeUnknown
	}
}

// hTimeline serves GET /api/timeline as a pure read projection of the
// selected job's ledger (or the newest job whose ledger has real evidence).
func (s *Server) hTimeline(w http.ResponseWriter, r *http.Request) {
	var ledger *Ledger
	if id := strings.TrimSpace(r.URL.Query().Get("job")); id != "" {
		job, ok := s.store.Get(id)
		if !ok {
			errJSON(w, http.StatusNotFound, "任务不存在")
			return
		}
		snapshot, err := job.timelineLedger()
		if err != nil {
			errJSON(w, http.StatusInternalServerError, "账本读取失败")
			return
		}
		ledger = snapshot
	} else {
		// No-param selection skips queued/empty jobs so a freshly queued job
		// with an empty ledger cannot mask an older job that has evidence.
		ledger = s.latestTimelineLedger()
	}
	writeJSON(w, http.StatusOK, BuildExposureTimeline(ledger, time.Now().UTC()))
}

func (s *Server) latestTimelineLedger() *Ledger {
	s.store.mu.RLock()
	ids := append([]string(nil), s.store.ord...)
	s.store.mu.RUnlock()
	for _, id := range ids {
		j, ok := s.store.Get(id)
		if !ok {
			continue
		}
		ledger, err := j.timelineLedger()
		if err != nil || !ledgerHasTimelineEvidence(ledger) {
			continue
		}
		return ledger
	}
	return nil
}

func ledgerHasTimelineEvidence(ledger *Ledger) bool {
	if ledger == nil {
		return false
	}
	return len(ledger.Assets) > 0 || len(ledger.Sightings) > 0 || len(ledger.Drifts) > 0
}

// timelineLedger returns a snapshot only; it never appends an Answer or
// otherwise mutates the ledger's five-object history.
func (j *Job) timelineLedger() (*Ledger, error) {
	j.mu.Lock()
	ledger := j.ledger
	ledgerFile := j.ledgerFile
	target := j.Target
	j.mu.Unlock()
	if ledger != nil {
		return ledger.Snapshot(), nil
	}
	if ledgerFile == "" {
		return nil, nil
	}
	loaded, err := loadLedger(ledgerFile, ledgerRoot(target))
	if err != nil {
		return nil, err
	}
	j.mu.Lock()
	if j.ledger == nil {
		j.ledger = loaded
	}
	current := j.ledger
	j.mu.Unlock()
	return current.Snapshot(), nil
}
