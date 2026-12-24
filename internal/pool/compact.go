package pool

import (
	"bufio"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/qsdm-tech/qsdm-mining-bootstrap/pulse"
)

// CompactReport says what a load or compaction did.
type CompactReport struct {
	DryRun       bool
	EventsIn     int   // journal events read
	BytesIn      int64 // journal size before
	EventsOut    int   // events in the compacted journal
	BytesOut     int64 // compacted journal size
	Legacy       bool  // the journal held full batch records (written before 2026-12-01)
	Archived     int   // full records moved to the archive by this load
	DroppedBatch int   // batch records the node never accepted (not kept)
	Shares       int
	Sessions     int
	Proofs       int
	Batches      int
	NextIndex    uint64
	Seq          uint64
	Digest       string // state digest: the full replay and the compacted journal's replay agree on it
}

func (r CompactReport) String() string {
	return fmt.Sprintf("dry_run=%v events_in=%d bytes_in=%d events_out=%d bytes_out=%d legacy=%v archived=%d "+
		"dropped_unaccepted_batches=%d shares=%d sessions=%d proofs=%d batches=%d next_index=%d seq=%d digest=%s",
		r.DryRun, r.EventsIn, r.BytesIn, r.EventsOut, r.BytesOut, r.Legacy, r.Archived, r.DroppedBatch, r.Shares,
		r.Sessions, r.Proofs, r.Batches, r.NextIndex, r.Seq, r.Digest)
}

// Compact loads the journal in cfg.DataDir exactly as the server does at boot and compacts it. It needs no pool
// key. With dryRun nothing in the data directory changes: the migrated archive and the compacted journal are
// written to temporary files, checked and removed.
func Compact(cfg Config, dryRun bool) (CompactReport, error) {
	jr, err := OpenJournal(cfg.DataDir)
	if err != nil {
		return CompactReport{}, err
	}
	defer jr.Close()
	p := newPool(cfg, nil, jr)
	rep, err := p.loadWith(dryRun)
	if p.arch != nil {
		p.arch.Close()
	}
	return rep, err
}

func (p *Pool) load() (CompactReport, error) { return p.loadWith(false) }

// loadWith streams the journal into the pool state. A journal written before 2026-12-01 holds every batch in full
// (window log, body, signature): those the node accepted are written to a new archive as their "submitted" event
// arrives (only the latest batch is held), and those it refused are dropped. Then the journal is compacted.
func (p *Pool) loadWith(dryRun bool) (CompactReport, error) {
	rep := CompactReport{DryRun: dryRun, BytesIn: p.jr.Size()}
	archPath := filepath.Join(p.jr.dir, ArchiveName)
	migPath := archPath + ".migrate"
	var mig *Archive
	var held *BatchRecord
	var ferr error
	err := p.jr.Replay(func(ev Event) {
		rep.EventsIn++
		if ferr != nil {
			return
		}
		if ev.Type == "batch" && ev.Batch != nil && ev.Archive == 0 && (ev.Batch.BodyHex != "" || len(ev.Batch.Window) > 0) {
			if mig == nil {
				rep.Legacy = true
				if mig, ferr = OpenArchive(migPath, true); ferr != nil {
					return
				}
			}
			b := *ev.Batch
			held = &b
			p.apply(Event{Type: ev.Type, At: ev.At, Batch: slimRecord(&b)})
			return
		}
		p.apply(ev)
		if ev.Type == "submitted" && held != nil && held.Seq == ev.Seq {
			full := *held
			full.TxID = ev.TxID
			held = nil
			ref, err := mig.Append(&full)
			if err != nil {
				ferr = err
				return
			}
			rep.Archived++
			p.mu.Lock()
			if i, ok := p.batchAt[ev.Seq]; ok {
				p.batches[i].Archive = ref
			}
			p.mu.Unlock()
		}
	})
	if err == nil {
		err = ferr
	}
	if err != nil {
		if mig != nil {
			mig.Close()
			os.Remove(migPath)
		}
		return rep, err
	}
	keep := ""
	if mig != nil {
		mig.Close()
		if dryRun {
			// Read the migrated records back from the temporary archive for the check below.
			if mig, err = OpenArchive(migPath, false); err != nil {
				return rep, err
			}
			p.arch = mig
			defer func() { mig.Close(); os.Remove(migPath) }()
		} else {
			// The new archive replaces any earlier one (a migration interrupted before its journal compaction).
			if err := os.Rename(migPath, archPath); err != nil {
				return rep, err
			}
			syncDir(p.jr.dir)
			keep = p.jr.path + ".legacy"
		}
	}
	if p.arch == nil {
		if _, serr := os.Stat(archPath); !(dryRun && errors.Is(serr, os.ErrNotExist)) {
			if p.arch, err = OpenArchive(archPath, false); err != nil {
				return rep, err
			}
		}
	}
	if dryRun {
		keep = "-"
	}
	c, err := p.compactLocked(keep)
	c.DryRun, c.EventsIn, c.BytesIn, c.Legacy, c.Archived = dryRun, rep.EventsIn, rep.BytesIn, rep.Legacy, rep.Archived
	if err != nil {
		return c, err
	}
	if err := p.checkArchive(); err != nil {
		return c, err
	}
	return c, nil
}

// slimRecord is a batch record without its window log, body, signature and weights (they are in the archive).
func slimRecord(b *BatchRecord) *BatchRecord {
	s := *b
	s.Window, s.BodyHex, s.SigHex, s.Weights = nil, "", "", nil
	return &s
}

// checkArchive reads back the newest archived record and checks it is the batch the journal says.
func (p *Pool) checkArchive() error {
	p.mu.Lock()
	var last *batchSummary
	for i := len(p.batches) - 1; i >= 0; i-- {
		if p.batches[i].Archive > 0 {
			b := p.batches[i]
			last = &b
			break
		}
	}
	p.mu.Unlock()
	if last == nil {
		return nil
	}
	if p.arch == nil {
		return fmt.Errorf("batch seq %d: %w (no archive file)", last.Seq, errNoArchive)
	}
	rec, err := p.arch.Read(last.Archive)
	if err != nil {
		return fmt.Errorf("archive: batch seq %d: %w", last.Seq, err)
	}
	if rec.Seq != last.Seq || rec.TxID != last.TxID || rec.BodyHex == "" {
		return fmt.Errorf("archive: record at %d is seq %d, the journal says %d", last.Archive, rec.Seq, last.Seq)
	}
	return nil
}

// compactLocked rewrites the journal as the shortest event list that replays to the current state: the kept
// shares, the sessions, the proof IDs, the accepted batches (slim), the published fee and a meta event with the counters. It replays
// the new file into a fresh pool and compares state digests before it replaces the journal. Callers hold p.wmu (or
// are loading). keep: where to keep the old journal as a hard link ("" none, "-" dry run: change nothing).
func (p *Pool) compactLocked(keep string) (CompactReport, error) {
	var rep CompactReport
	tmp := p.jr.path + ".compact"
	p.mu.Lock()
	shares := append([]acceptedShare(nil), p.shares...)
	sess := make([]sessDigest, 0, len(p.sess))
	for id, s := range p.sess {
		sess = append(sess, sessDigest{id, *s})
	}
	proofs := make([]string, 0, len(p.proofs))
	for id := range p.proofs {
		proofs = append(proofs, id)
	}
	proofOwner := make(map[string]pulse.Address, len(p.proofs))
	for id, o := range p.proofs {
		proofOwner[id] = o
	}
	var batches []batchSummary
	for _, b := range p.batches {
		if b.TxID != "" {
			batches = append(batches, b)
		}
	}
	rep.DroppedBatch = len(p.batches) - len(batches)
	nextIndex, seq, acc, sol, fee := p.nextIndex, p.seq, p.stats.accepted, p.stats.solutions, p.fee
	p.mu.Unlock()
	sort.Slice(sess, func(i, j int) bool { return sess[i].id < sess[j].id })
	sort.Strings(proofs)

	f, err := os.OpenFile(tmp, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o600)
	if err != nil {
		return rep, err
	}
	defer os.Remove(tmp) // a no-op once renamed
	w := bufio.NewWriterSize(f, 1<<20)
	enc := json.NewEncoder(w)
	n := 0
	put := func(ev Event) {
		if err == nil {
			err = enc.Encode(ev)
			n++
		}
	}
	for _, s := range shares {
		put(Event{Type: "share", Index: s.Index, Owner: string(s.Owner), Worker: s.Worker, Difficulty: s.Difficulty, JobID: s.JobID, At: s.At})
	}
	for _, r := range sess {
		put(Event{Type: "session", Session: r.id, Login: r.s.Raw, FixedDiff: r.s.FixedDiff, MinDiff: r.s.MinDiff, At: r.s.LastSeen})
	}
	for _, id := range proofs {
		put(Event{Type: "proof", ProofID: id, Owner: string(proofOwner[id])})
	}
	for _, b := range batches {
		put(Event{Type: "batch", At: b.Created, Archive: b.Archive, Batch: &BatchRecord{Seq: b.Seq, Height: b.Height,
			Created: b.Created, TxID: b.TxID, FeeBPS: b.FeeBPS, Pooled: b.Pooled, Expected: b.Expected}})
	}
	if fee != nil {
		put(Event{Type: "fee", Fee: fee, At: time.Now().UTC()})
	}
	put(Event{Type: "meta", Index: nextIndex, Seq: seq, Accepted: acc, Solutions: sol, At: time.Now().UTC()})
	if err == nil {
		err = w.Flush()
	}
	if err == nil {
		err = f.Sync()
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return rep, fmt.Errorf("write compacted journal: %w", err)
	}
	st, err := os.Stat(tmp)
	if err != nil {
		return rep, err
	}
	rep.EventsOut, rep.BytesOut = n, st.Size()

	want := stateDigest(shares, sess, proofs, proofOwner, batches, fee, nextIndex, seq, acc, sol)
	q := newPool(p.cfg, p.key, nil)
	if err := (&Journal{path: tmp}).Replay(q.apply); err != nil {
		return rep, fmt.Errorf("replay compacted journal: %w", err)
	}
	if got := q.digest(); got != want {
		return rep, fmt.Errorf("the compacted journal replays to state %s, the full replay is %s: journal unchanged", got, want)
	}
	rep.Digest = want
	rep.Shares, rep.Sessions, rep.Proofs, rep.Batches = len(shares), len(sess), len(proofs), len(batches)
	rep.NextIndex, rep.Seq = nextIndex, seq
	if keep == "-" {
		return rep, nil
	}
	if err := p.jr.replaceWith(tmp, keep); err != nil {
		return rep, err
	}
	p.mu.Lock()
	p.batches = batches
	p.batchAt = make(map[uint64]int, len(batches))
	for i, b := range batches {
		p.batchAt[b.Seq] = i
	}
	p.mu.Unlock()
	p.since = 0
	return rep, nil
}

type sessDigest struct {
	id string
	s  session
}

// digest is the state digest of the pool as it stands (all batch summaries it holds).
func (p *Pool) digest() string {
	p.mu.Lock()
	defer p.mu.Unlock()
	sess := make([]sessDigest, 0, len(p.sess))
	for id, s := range p.sess {
		sess = append(sess, sessDigest{id, *s})
	}
	sort.Slice(sess, func(i, j int) bool { return sess[i].id < sess[j].id })
	proofs := make([]string, 0, len(p.proofs))
	for id := range p.proofs {
		proofs = append(proofs, id)
	}
	sort.Strings(proofs)
	return stateDigest(p.shares, sess, proofs, p.proofs, p.batches, p.fee, p.nextIndex, p.seq, p.stats.accepted, p.stats.solutions)
}

// stateDigest hashes everything a restart must restore: shares in order, sessions and proofs sorted, accepted
// batches in order with their expected payouts, the published fee and the counters.
func stateDigest(shares []acceptedShare, sess []sessDigest, proofs []string, owner map[string]pulse.Address,
	batches []batchSummary, fee *FeeRecord, nextIndex, seq, acc, sol uint64) string {
	h := sha256.New()
	w := bufio.NewWriter(h)
	for _, s := range shares {
		fmt.Fprintf(w, "s %d %s %q %d %q %d\n", s.Index, s.Owner, s.Worker, s.Difficulty, s.JobID, s.At.UnixNano())
	}
	for _, r := range sess {
		fmt.Fprintf(w, "u %s %q %d %d %d\n", r.id, r.s.Raw, r.s.FixedDiff, r.s.MinDiff, r.s.LastSeen.UnixNano())
	}
	for _, id := range proofs {
		fmt.Fprintf(w, "p %q %s\n", id, owner[id])
	}
	for _, b := range batches {
		var pays []string
		for _, py := range b.Expected {
			pays = append(pays, fmt.Sprintf("%s:%d:%s", py.To, py.Amount, py.Kind))
		}
		fmt.Fprintf(w, "b %d %d %d %q %d %d %d %s\n", b.Seq, b.Height, b.Created.UnixNano(), b.TxID, b.FeeBPS, b.Pooled,
			b.Archive, strings.Join(pays, ","))
	}
	if fee != nil {
		fmt.Fprintf(w, "f %d %d %q %d\n", fee.BPS, fee.NextBPS, fee.NextFrom, fee.NoticeDays)
	}
	fmt.Fprintf(w, "m %d %d %d %d\n", nextIndex, seq, acc, sol)
	_ = w.Flush()
	return hex.EncodeToString(h.Sum(nil))
}

var errNoArchive = errors.New("batch is not archived")
