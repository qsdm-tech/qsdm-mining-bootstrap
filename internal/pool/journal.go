package pool

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"time"
)

// Event is one journal line. The journal is the pool's only state: replaying
// it rebuilds sessions, the share window, reported proofs and batches.
type Event struct {
	Type       string       `json:"type"`
	At         time.Time    `json:"at"`
	Session    string       `json:"session,omitempty"`
	Login      string       `json:"login,omitempty"`
	FixedDiff  uint64       `json:"fixed_diff,omitempty"`
	MinDiff    uint64       `json:"min_diff,omitempty"`
	Owner      string       `json:"owner,omitempty"`
	Worker     string       `json:"worker,omitempty"`
	Difficulty uint64       `json:"difficulty,omitempty"`
	JobID      string       `json:"job_id,omitempty"`
	Solution   bool         `json:"solution,omitempty"`
	ProofID    string       `json:"proof_id,omitempty"`
	Batch      *BatchRecord `json:"batch,omitempty"`
	Index      uint64       `json:"index,omitempty"` // share: the pool's running share number
	Seq        uint64       `json:"seq,omitempty"`   // submitted: the batch
	TxID       string       `json:"tx_id,omitempty"` // submitted: the node's tx ID
	// Archive is a batch's place in the batch archive (byte offset + 1; 0: not archived). A batch event carries
	// the slim record (no window log, body or signature); the full record is in the archive.
	Archive int64 `json:"archive,omitempty"`
	// meta (written last by a compaction): the counters a compacted journal no longer derives from its events.
	// Index is the next share index, Seq the last batch sequence.
	Accepted  uint64 `json:"accepted,omitempty"`
	Solutions uint64 `json:"solutions,omitempty"`
	// fee: the fee the pool has published (feenotice.go).
	Fee *FeeRecord `json:"fee,omitempty"`
}

// Journal is an append-only JSON-lines file, fsynced on every append.
type Journal struct {
	mu   sync.Mutex
	dir  string
	path string
	f    *os.File
}

// OpenJournal opens (or creates) dir/pulse-journal.jsonl with mode 0600.
func OpenJournal(dir string) (*Journal, error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	path := filepath.Join(dir, "pulse-journal.jsonl")
	f, err := os.OpenFile(path, os.O_CREATE|os.O_APPEND|os.O_RDWR, 0o600)
	if err != nil {
		return nil, err
	}
	return &Journal{dir: dir, path: path, f: f}, nil
}

// Append writes one event and syncs it to disk.
func (j *Journal) Append(ev Event) error {
	b, err := json.Marshal(ev)
	if err != nil {
		return err
	}
	j.mu.Lock()
	defer j.mu.Unlock()
	if _, err := j.f.Write(append(b, '\n')); err != nil {
		return err
	}
	return j.f.Sync()
}

// Replay feeds every complete line to apply. A torn last line (a crash
// mid-write) is ignored; a bad line anywhere else is an error.
func (j *Journal) Replay(apply func(Event)) error {
	f, err := os.Open(j.path)
	if err != nil {
		return err
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 1<<20), 64<<20)
	var pendingErr error
	n := 0
	for sc.Scan() {
		n++
		if pendingErr != nil {
			return pendingErr
		}
		var ev Event
		if err := json.Unmarshal(sc.Bytes(), &ev); err != nil {
			pendingErr = fmt.Errorf("journal line %d: %w", n, err)
			continue
		}
		apply(ev)
	}
	if err := sc.Err(); err != nil && !errors.Is(err, bufio.ErrTooLong) {
		return err
	}
	return nil
}

// Size is the journal's current length in bytes.
func (j *Journal) Size() int64 {
	j.mu.Lock()
	defer j.mu.Unlock()
	st, err := j.f.Stat()
	if err != nil {
		return -1
	}
	return st.Size()
}

// replaceWith atomically makes the file at tmp (already written and synced) the journal: the old journal is
// kept as a hard link at keep when keep is not empty, tmp is renamed over the journal, the directory is synced
// and the journal is reopened for appends.
func (j *Journal) replaceWith(tmp, keep string) error {
	j.mu.Lock()
	defer j.mu.Unlock()
	if keep != "" {
		_ = os.Remove(keep)
		if err := os.Link(j.path, keep); err != nil {
			return fmt.Errorf("keep the old journal: %w", err)
		}
	}
	// Close before the rename (Windows refuses to replace an open file), then reopen whichever file is in place.
	_ = j.f.Close()
	rerr := os.Rename(tmp, j.path)
	if rerr == nil {
		syncDir(j.dir)
	}
	f, err := os.OpenFile(j.path, os.O_CREATE|os.O_APPEND|os.O_RDWR, 0o600)
	if err != nil {
		return err
	}
	j.f = f
	return rerr
}

func syncDir(dir string) {
	if d, err := os.Open(dir); err == nil {
		_ = d.Sync()
		_ = d.Close()
	}
}

// Close closes the file.
func (j *Journal) Close() error { return j.f.Close() }

func jsonUnmarshal(b []byte, v any) error { return json.Unmarshal(b, v) }
