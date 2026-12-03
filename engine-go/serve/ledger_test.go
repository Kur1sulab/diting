package serve

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/Kur1sulab/diting/engine-go/subdomain"
)

func TestLedgerPersistsFiveObjectsAndRegeneratesAnswer(t *testing.T) {
	at := time.Date(2026, 12, 2, 10, 0, 0, 0, time.UTC)
	ledger := &Ledger{Root: "example.com"}
	ledger.RecordResult("run-1", t.TempDir(), &Result{
		Target: "example.com",
		Base:   "https://example.com",
		Subs: []subdomain.VerifyRow{
			{Host: "passive.example.com", Alive: false},
		},
		APIs: []map[string]any{{"path": "/openapi.json", "status": 200}},
	}, at)

	if len(ledger.Runs) != 1 || len(ledger.Assets) < 2 || len(ledger.Sightings) < 2 || len(ledger.Answers) != 1 {
		t.Fatalf("five-object ledger incomplete: runs=%d assets=%d sightings=%d answers=%d", len(ledger.Runs), len(ledger.Assets), len(ledger.Sightings), len(ledger.Answers))
	}
	if ledger.Answers[0].Receipt.Writes != 0 || !ledger.Answers[0].Receipt.ReadOnly {
		t.Fatalf("answer receipt must be read-only: %+v", ledger.Answers[0].Receipt)
	}

	path := filepath.Join(t.TempDir(), ".diting.ledger")
	if err := saveLedger(path, ledger); err != nil {
		t.Fatalf("save ledger: %v", err)
	}
	loaded, err := loadLedger(path, "example.com")
	if err != nil {
		t.Fatalf("load ledger: %v", err)
	}
	if len(loaded.Assets) != len(ledger.Assets) || len(loaded.Sightings) != len(ledger.Sightings) {
		t.Fatalf("loaded snapshot changed: assets=%d/%d sightings=%d/%d", len(loaded.Assets), len(ledger.Assets), len(loaded.Sightings), len(ledger.Sightings))
	}
	oldID := loaded.Answers[0].ID
	answer := loaded.RegenerateLatest(at.Add(time.Minute))
	if answer == nil || answer.ID == oldID || len(loaded.Answers) != 2 {
		t.Fatalf("regeneration must append a new answer: old=%q new=%v count=%d", oldID, answer, len(loaded.Answers))
	}
}

func TestAnswerHandlerAppendsWithoutEditablePayload(t *testing.T) {
	srv := newTestServer(t)
	ledger := &Ledger{Root: "example.com"}
	ledger.Answers = []Answer{{ID: "answer-1", Sentence: "只读回答", Receipt: AnswerReceipt{Writes: 0, ReadOnly: true}}}
	j := &Job{ID: "job-1", Target: "example.com", Kind: "domain", Status: JobDone, Created: time.Now(), ledger: ledger, subs: map[chan Event]struct{}{}}
	srv.store.Add(j)

	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/api/jobs/job-1/answer", nil)
	srv.hAnswer(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("answer endpoint = %d: %s", rec.Code, rec.Body.String())
	}
	var view JobView
	if err := json.Unmarshal(rec.Body.Bytes(), &view); err != nil {
		t.Fatalf("answer response is not JSON: %v", err)
	}
	if view.Answer == nil || len(view.Ledger.Answers) != 2 || view.Answer.Receipt.Writes != 0 {
		t.Fatalf("answer endpoint must append read-only answer: answer=%+v ledger=%+v", view.Answer, view.Ledger)
	}
}

func TestJobFinishPersistsReadableEvidenceEvent(t *testing.T) {
	dir := t.TempDir()
	created := time.Now().Add(-time.Second)
	j := &Job{
		ID: "job-finish-1", Target: "example.com", Kind: "domain", Out: dir,
		Status: JobRunning, Created: created, Steps: []*Step{}, subs: map[chan Event]struct{}{},
		ledger: &Ledger{Root: "example.com"}, ledgerFile: filepath.Join(dir, ".ledger"), ledgerMu: &sync.Mutex{},
	}

	j.finish(&Result{Target: "example.com", Base: "https://example.com"}, created)
	view := j.View()
	if view.Status != JobDone || view.Ledger == nil || len(view.Ledger.Events) != 1 {
		t.Fatalf("finish must expose one ledger event: status=%s ledger=%+v", view.Status, view.Ledger)
	}
	event := view.Ledger.Events[0]
	if event.JobID != j.ID || event.Target != j.Target || event.Status != JobDone || event.Timestamp.IsZero() {
		t.Fatalf("event identity incomplete: %+v", event)
	}
	if event.ArtifactPath == "" || event.ArtifactSHA256 == "" {
		t.Fatalf("event must point to a hashed artifact: %+v", event)
	}
	artifact, err := os.ReadFile(event.ArtifactPath)
	if err != nil {
		t.Fatalf("read artifact: %v", err)
	}
	sum := sha256.Sum256(artifact)
	if got := hex.EncodeToString(sum[:]); got != event.ArtifactSHA256 {
		t.Fatalf("artifact digest mismatch: got=%s event=%s", got, event.ArtifactSHA256)
	}
	loaded, err := loadLedger(j.ledgerFile, j.Target)
	if err != nil {
		t.Fatalf("read ledger: %v", err)
	}
	if err := verifyLedgerEvent(j.ledgerFile, loaded.Events[0]); err != nil {
		t.Fatalf("read-back verification: %v", err)
	}

	// A second terminal callback must not create a second event.
	j.finish(&Result{Target: "example.com"}, created)
	if got := len(j.View().Ledger.Events); got != 1 {
		t.Fatalf("terminal callback must be idempotent, events=%d", got)
	}
}
