package pool

import (
	"bytes"
	"context"
	"crypto/sha256"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/qsdm-tech/qsdm-mining-bootstrap/pulse"
)

// activeWithShare makes the chain rule active and gives alice one share in the window; alice is a member.
func activeWithShare(t *testing.T) (*Pool, *fakeProducer, *Poller, *miner, string) {
	t.Helper()
	p, _, fp, pl, dir := newTestPool(t, true)
	h := p.Handler()
	alice := register(t, h, "rig1", "md=128")
	j := p.CurrentJob()
	var count uint32
	for _, c := range j.Roots {
		count = c
	}
	n1, _ := mine(t, p, j, 128, 0)
	if r := share(t, h, alice, j.ID, n1, count); !r.Accepted {
		t.Fatalf("%+v", r)
	}
	fp.act, fp.tip = 1_118_160, 1_118_170
	fp.members = []string{string(alice.k.ID())}
	return p, fp, pl, alice, dir
}

// The 2026-12-01 outage: a backlog of escrowed proofs made the settle tx's payload larger than the node's 64 KiB,
// and the node refused every batch as "malformed PULSE transaction". Now each batch takes the oldest proofs that
// fit, and the backlog drains over the next blocks.
func TestSettleFitsTheNodePayloadLimit(t *testing.T) {
	p, fp, pl, alice, _ := activeWithShare(t)
	const backlog = 1000
	var all []EscrowedProof
	var total uint64
	for i := 0; i < backlog; i++ {
		e := EscrowedProof{ProofID: fmt.Sprintf("%064x", 7919*i+13), Owner: string(alice.k.ID()), Dust: 1_000_000 + uint64(i), Height: 1_118_000 + uint64(i%37)}
		all = append(all, e)
		total += e.Dust
	}
	// The batch the old pool built (every escrowed proof, up to the decoder bound of 4,096) does not fit.
	ids := make([]string, len(all))
	for i, e := range all {
		ids[i] = e.ProofID
	}
	old := &pulse.Batch{ProofIDs: ids, Weights: []pulse.Weight{{Owner: alice.k.ID(), Weight: 1}}}
	if pulse.SettlePayloadLen(pulse.BatchEncodedLen(old)) <= pulse.MaxTxPayload {
		t.Fatal("the test backlog fits in one batch; it would not reproduce the outage")
	}
	fp.escrowed = append([]EscrowedProof(nil), all...)
	settled := map[string]bool{}
	var paid uint64
	for round := 0; len(fp.escrowed) > 0; round++ {
		if round > 10 {
			t.Fatal("the backlog does not drain")
		}
		if err := pl.Once(context.Background()); err != nil {
			t.Fatalf("round %d: %v", round, err)
		}
		env := fp.submitted[len(fp.submitted)-1]
		if len(env.Payload) > pulse.MaxTxPayload {
			t.Fatalf("payload %d bytes", len(env.Payload))
		}
		recs, _ := p.Batches(0, 100)
		rec := recs[len(recs)-1]
		if rec.Seq != uint64(round+1) {
			t.Fatalf("round %d: seq %d", round, rec.Seq)
		}
		// The oldest proofs (height, then ID) went first, and one more would not have fit.
		rest := append([]EscrowedProof(nil), fp.escrowed...)
		sort.Slice(rest, func(i, j int) bool {
			if rest[i].Height != rest[j].Height {
				return rest[i].Height < rest[j].Height
			}
			return rest[i].ProofID < rest[j].ProofID
		})
		want := map[string]bool{}
		for _, e := range rest[:len(rec.Proofs)] {
			want[e.ProofID] = true
		}
		for _, id := range rec.Proofs {
			if !want[id] || settled[id] {
				t.Fatalf("round %d: proof %s is not among the oldest or settled twice", round, id)
			}
			settled[id] = true
		}
		if rec.Deferred != len(rest)-len(rec.Proofs) {
			t.Fatalf("deferred %d, want %d", rec.Deferred, len(rest)-len(rec.Proofs))
		}
		if rec.Deferred > 0 && pulse.SettlePayloadLen(len(rec.BodyHex)/2+66) <= pulse.MaxTxPayload {
			t.Fatalf("round %d: one more proof would have fit", round)
		}
		paid += rec.Pooled
		// The chain settles the batch: those proofs leave the escrow.
		var left []EscrowedProof
		for _, e := range fp.escrowed {
			if !settled[e.ProofID] {
				left = append(left, e)
			}
		}
		fp.escrowed, fp.lastSeq = left, rec.Seq
		fp.tip++
	}
	if len(settled) != backlog || paid != total {
		t.Fatalf("settled %d proofs, %d dust; want %d, %d", len(settled), paid, backlog, total)
	}
}

// A batch the node refuses is not journaled: before the fix every refused batch (window log included, ~280 KB)
// was appended to the journal once per block.
func TestRefusedBatchesAreNotJournaled(t *testing.T) {
	p, fp, pl, alice, _ := activeWithShare(t)
	fp.escrowed = []EscrowedProof{{ProofID: "proof-a", Owner: string(alice.k.ID()), Dust: 300_000_000, Height: 1_118_165}}
	fp.refuse = `{"message":"pulse: refused for the test"}`
	size := p.jr.Size()
	for i := 0; i < 5; i++ {
		err := pl.Once(context.Background())
		if err == nil || !strings.Contains(err.Error(), "HTTP 422") {
			t.Fatalf("refusal %d: %v", i, err)
		}
		fp.tip++
	}
	if got := p.jr.Size(); got != size {
		t.Fatalf("the journal grew from %d to %d bytes on refused batches", size, got)
	}
	if recs, _ := p.Batches(0, 100); len(recs) != 0 || p.Address(alice.k.ID()).ExpectedDust != 0 {
		t.Fatal("a refused batch is published or counted as expected")
	}
	fp.refuse = ""
	if err := pl.Once(context.Background()); err != nil {
		t.Fatal(err)
	}
	recs, _ := p.Batches(0, 100)
	if len(recs) != 1 || recs[0].Seq != 1 || recs[0].TxID == "" {
		t.Fatalf("after the node accepts: %+v", recs)
	}
}

// legacyJournal writes a journal the way the pool wrote it before 2026-12-01: full batch records (window log,
// body, signature) in the journal, the tx ID in a later "submitted" event, refused batches journaled too.
func legacyJournal(t *testing.T, dir string, owner pulse.Address, login string) {
	t.Helper()
	jr, err := OpenJournal(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer jr.Close()
	at := time.Date(2026, 11, 28, 10, 17, 0, 0, time.UTC)
	put := func(ev Event) {
		at = at.Add(time.Second)
		if ev.At.IsZero() {
			ev.At = at
		}
		if err := jr.Append(ev); err != nil {
			t.Fatal(err)
		}
	}
	put(Event{Type: "session", Session: "s1", Login: login, MinDiff: 128})
	idx := uint64(0)
	shares := func(n int) {
		for i := 0; i < n; i++ {
			put(Event{Type: "share", Session: "s1", Owner: string(owner), Worker: "rig1", Difficulty: 128, JobID: "j1", Index: idx, Solution: i == 0})
			idx++
		}
	}
	window := func() []pulse.LogShare {
		var w []pulse.LogShare
		for i := int(idx) - 1; i >= 0; i-- {
			w = append(w, pulse.LogShare{Index: uint64(i), Owner: owner, Difficulty: 128})
		}
		return w
	}
	batch := func(seq uint64, proof string) {
		put(Event{Type: "batch", Batch: &BatchRecord{Seq: seq, Height: 1_210_000 + seq, FeeBPS: 100, Target: 1 << 27, Window: window(),
			Pooled: 300_000_000, Expected: []pulse.Payout{{To: owner, Amount: 297_000_000, Kind: "member"}, {To: pulse.Address(feeAddr()), Amount: 3_000_000, Kind: "fee"}},
			BodyHex: strings.Repeat("ab", 400), SigHex: strings.Repeat("cd", 4627), Proofs: []string{proof},
			Weights: []pulse.Weight{{Owner: owner, Weight: 128 * idx}}, Created: at}})
	}
	shares(5)
	put(Event{Type: "proof", Owner: string(owner), ProofID: "reported-1"})
	batch(1, "p1")
	put(Event{Type: "submitted", Seq: 1, TxID: "pulse-x-1"})
	shares(2)
	batch(2, "p2") // refused by the node: no "submitted"
	batch(3, "p3") // refused
	batch(4, "p4")
	put(Event{Type: "submitted", Seq: 4, TxID: "pulse-x-2"})
	shares(3)
}

func fileSum(t *testing.T, path string) [32]byte {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return sha256.Sum256(b)
}

func TestLegacyJournalMigratesAndCompacts(t *testing.T) {
	k, _ := pulse.NewKeyPair()
	m, _ := pulse.NewKeyPair()
	owner := m.ID()
	dir := t.TempDir()
	legacyJournal(t, dir, owner, string(owner)+".rig1")
	jpath := filepath.Join(dir, "pulse-journal.jsonl")
	before := fileSum(t, jpath)
	cfg := Config{Listen: "127.0.0.1:0", FeeTo: feeAddr(), FloorDust: 1_000_000, ShareDifficulty: 64, MinShareDiff: 16, DataDir: dir}

	// The dry run changes nothing in the directory.
	rep, err := Compact(cfg, true)
	if err != nil {
		t.Fatal(err)
	}
	if !rep.Legacy || rep.Archived != 2 || rep.DroppedBatch != 2 || rep.Shares != 10 || rep.Batches != 2 || rep.Seq != 4 {
		t.Fatalf("dry run report %s", rep)
	}
	ents, _ := os.ReadDir(dir)
	if len(ents) != 1 || fileSum(t, jpath) != before {
		t.Fatalf("the dry run changed the directory: %v", ents)
	}

	jr, err := OpenJournal(dir)
	if err != nil {
		t.Fatal(err)
	}
	p, err := New(cfg, k, jr)
	if err != nil {
		t.Fatal(err)
	}
	// The first start with an older journal also records the published fee; all else is what the dry run read.
	fee := p.fee
	p.fee = nil
	if d := p.digest(); d != rep.Digest || fee == nil {
		t.Fatalf("the dry run and the real load disagree: %s vs %s (fee record %v)", rep.Digest, d, fee)
	}
	p.fee = fee
	d1 := p.digest()
	p.mu.Lock()
	ok := len(p.shares) == 10 && p.nextIndex == 10 && p.seq == 4 && len(p.sess) == 1 && p.stats.accepted == 10 && p.stats.solutions == 3 &&
		len(p.proofs) == 5 && len(p.batches) == 2 && p.batches[0].TxID == "pulse-x-1" && p.batches[1].Seq == 4
	p.mu.Unlock()
	if !ok {
		t.Fatal("the migrated state is not the legacy state")
	}
	recs, err := p.Batches(0, 100)
	if err != nil || len(recs) != 2 || len(recs[0].Window) != 5 || len(recs[1].Window) != 7 || recs[1].TxID != "pulse-x-2" || recs[1].SigHex == "" {
		t.Fatalf("archived records: %v %d", err, len(recs))
	}
	if got := p.Address(owner).ExpectedDust; got != 2*297_000_000 {
		t.Fatalf("expected dust %d counts refused batches", got)
	}
	// The original journal is kept (hard link); the new one has no window logs.
	if fileSum(t, jpath+".legacy") != before {
		t.Fatal("the legacy journal was not kept as it was")
	}
	jb, _ := os.ReadFile(jpath)
	if bytes.Contains(jb, []byte("window_log\":[{")) || bytes.Contains(jb, []byte(`"signature":"cd`)) {
		t.Fatal("the compacted journal still holds window logs or signatures")
	}
	// A restart replays the compacted journal to the same state, and the next load is not a migration.
	p.Close()
	jr.Close()
	jr2, _ := OpenJournal(dir)
	defer jr2.Close()
	p2, err := New(cfg, k, jr2)
	if err != nil {
		t.Fatal(err)
	}
	defer p2.Close()
	if d2 := p2.digest(); d2 != d1 {
		t.Fatalf("restart digest %s, want %s", d2, d1)
	}
	if recs2, _ := p2.Batches(2, 100); len(recs2) != 1 || recs2[0].Seq != 4 {
		t.Fatalf("batches from seq 2 after restart: %d", len(recs2))
	}
}

// The running pool compacts its journal every compactEvery events and loses nothing.
func TestPeriodicCompactionKeepsState(t *testing.T) {
	defer func(n int) { compactEvery = n }(compactEvery)
	compactEvery = 10
	p, _, _, _, dir := newTestPool(t, true)
	m, _ := pulse.NewKeyPair()
	if err := p.record(Event{Type: "session", Session: "s", Login: string(m.ID()) + ".w", At: time.Now()}); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 25; i++ {
		if err := p.record(Event{Type: "share", Session: "s", Owner: string(m.ID()), Worker: "w", Difficulty: 64, Index: uint64(i), JobID: "j", At: time.Now()}); err != nil {
			t.Fatal(err)
		}
	}
	if p.since >= compactEvery || p.since != 26%10 {
		t.Fatalf("since %d", p.since)
	}
	d := p.digest()
	p.Close()
	p.jr.Close()
	jr, _ := OpenJournal(dir)
	defer jr.Close()
	p2, err := New(p.cfg, p.key, jr)
	if err != nil {
		t.Fatal(err)
	}
	defer p2.Close()
	if p2.digest() != d {
		t.Fatal("periodic compaction lost state")
	}
}

// A torn member at the archive's end (a crash mid-append) is never referenced and does not break later appends.
func TestArchiveTornTail(t *testing.T) {
	path := filepath.Join(t.TempDir(), ArchiveName)
	a, err := OpenArchive(path, false)
	if err != nil {
		t.Fatal(err)
	}
	r1, _ := a.Append(&BatchRecord{Seq: 1, TxID: "a"})
	if _, err := a.f.WriteAt([]byte{0x1f, 0x8b, 8, 0, 1, 2}, a.size); err != nil {
		t.Fatal(err)
	}
	a.Close()
	a, _ = OpenArchive(path, false)
	defer a.Close()
	r2, err := a.Append(&BatchRecord{Seq: 2, TxID: "b"})
	if err != nil {
		t.Fatal(err)
	}
	b1, err1 := a.Read(r1)
	b2, err2 := a.Read(r2)
	if err1 != nil || err2 != nil || b1.Seq != 1 || b2.Seq != 2 {
		t.Fatalf("%v %v", err1, err2)
	}
}
