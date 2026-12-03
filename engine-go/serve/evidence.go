package serve

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"time"
)

// jobEvidenceArtifact is the canonical, per-job read-back artifact. It is
// written before the terminal ledger event so the event can hash real bytes.
type jobEvidenceArtifact struct {
	JobID     string    `json:"job_id"`
	Target    string    `json:"target"`
	Status    string    `json:"status"`
	Timestamp time.Time `json:"timestamp"`
	Result    *Result   `json:"result"`
	Steps     []*Step   `json:"steps"`
}

// writeEvidenceArtifact atomically replaces one evidence file and never leaves
// a partially written JSON artifact for the ledger to reference.
func writeEvidenceArtifact(path string, value any) error {
	data, err := json.MarshalIndent(value, "", "  ")
	if err != nil {
		return fmt.Errorf("序列化任务产物: %w", err)
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return fmt.Errorf("创建任务产物目录: %w", err)
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), ".job-evidence-*.tmp")
	if err != nil {
		return fmt.Errorf("创建任务产物临时文件: %w", err)
	}
	tmpName := tmp.Name()
	defer os.Remove(tmpName)
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("写入任务产物: %w", err)
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("同步任务产物: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("关闭任务产物: %w", err)
	}
	if err := os.Rename(tmpName, path); err != nil {
		return fmt.Errorf("替换任务产物: %w", err)
	}
	return nil
}

// terminalMutex returns the per-job serialization gate used by terminal
// callbacks and answer regeneration. It is initialized under the job lock so
// manually constructed jobs and normal started jobs share the same behavior.
func (j *Job) terminalMutex() *sync.Mutex {
	j.mu.Lock()
	defer j.mu.Unlock()
	if j.ledgerMu == nil {
		j.ledgerMu = &sync.Mutex{}
	}
	return j.ledgerMu
}

func (j *Job) evidenceSteps() []*Step {
	j.mu.Lock()
	defer j.mu.Unlock()
	steps := make([]*Step, 0, len(j.Steps))
	for _, step := range j.Steps {
		if step == nil {
			continue
		}
		copyStep := *step
		steps = append(steps, &copyStep)
	}
	return steps
}

// persistTerminalEvidence writes one artifact, records the real result in the
// ledger, appends one terminal event, then reads both artifact and ledger back
// through appendEvidenceEvent's digest verification.
func (j *Job) persistTerminalEvidence(status string, result *Result, at time.Time) error {
	if j.Out == "" {
		return fmt.Errorf("任务产物目录为空")
	}
	artifactPath := filepath.Join(j.Out, "job-evidence-"+j.ID+".json")
	artifact := jobEvidenceArtifact{
		JobID: j.ID, Target: j.Target, Status: status, Timestamp: at,
		Result: result, Steps: j.evidenceSteps(),
	}
	if err := writeEvidenceArtifact(artifactPath, artifact); err != nil {
		return err
	}
	digest, _, err := artifactDigest(artifactPath)
	if err != nil {
		return err
	}

	j.mu.Lock()
	ledger := j.ledger
	ledgerFile := j.ledgerFile
	j.mu.Unlock()
	if ledgerFile == "" {
		ledgerFile = ledgerPath(j.Out)
	}
	if ledger == nil {
		ledger, err = loadLedger(ledgerFile, ledgerRoot(j.Target))
		if err != nil {
			return err
		}
		j.mu.Lock()
		if j.ledger == nil {
			j.ledger = ledger
		} else {
			ledger = j.ledger
		}
		j.ledgerFile = ledgerFile
		j.mu.Unlock()
	}

	// RecordResult owns the answer/asset/sighting snapshot. The event below is
	// the separate terminal receipt and is deliberately appended exactly once.
	ledger.RecordResult(j.ID, j.Out, result, at)
	event := EvidenceEvent{
		ID: j.ID, JobID: j.ID, Target: j.Target, Status: status,
		Timestamp: at, ArtifactPath: artifactPath, ArtifactSHA256: digest,
	}
	if err := appendEvidenceEvent(ledgerFile, ledger, event); err != nil {
		return err
	}
	return verifyLedgerEvent(ledgerFile, event)
}

// terminalize is shared by normal and cancelled job paths. It serializes
// terminal callbacks, so repeated callbacks do not append a second event.
func (j *Job) terminalize(status string, result *Result, started time.Time) {
	if result == nil {
		result = &Result{Target: j.Target}
	}
	result.Elapsed = time.Since(started).Milliseconds()
	ended := time.Now().UTC()

	gate := j.terminalMutex()
	gate.Lock()
	j.mu.Lock()
	if j.finalized {
		j.mu.Unlock()
		gate.Unlock()
		return
	}
	j.mu.Unlock()

	persistErr := j.persistTerminalEvidence(status, result, ended)
	j.mu.Lock()
	j.Status = status
	if persistErr != nil {
		j.Status = JobFailed
		j.Err = persistErr.Error()
	}
	j.Ended = &ended
	j.Result = result
	j.finalized = true
	j.mu.Unlock()
	gate.Unlock()

	if persistErr != nil {
		j.logf("err", "终态证据账本写入失败：%v", persistErr)
	} else if status == JobStopped {
		j.logf("warn", "任务已停止（保留已得到的 %d 条结果）", result.Counters().Ports+result.Counters().Paths+result.Counters().APIs)
	} else {
		c := result.Counters()
		j.logf("ok", "测绘完成：%d 子域 / %d 端口 / %d 路径 / %d API 命中，用时 %.1fs",
			c.Subs, c.Ports, c.Paths, c.APIs, float64(result.Elapsed)/1000)
	}
	j.emit(Event{Type: "job", Job: j.View()})
}
