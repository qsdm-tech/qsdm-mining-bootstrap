package pool

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"log"
	"math/big"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/qsdm-tech/qsdm-mining-bootstrap/internal/qsdmpow"
	"github.com/qsdm-tech/qsdm-mining-bootstrap/pulse"
)

// RegisterDomain separates miner registration signatures.
const RegisterDomain = "QSDM/pulse/register/v1\x00"

// Config is the pool's settings; every policy number is the operator's choice.
type Config struct {
	Listen            string `json:"listen"`           // loopback address, e.g. 127.0.0.1:17760
	ProducerAPI       string `json:"producer_api"`     // e.g. http://127.0.0.1:18080/api/v1
	DataDir           string `json:"data_dir"`         // journal location
	KeyFile           string `json:"key_file"`         // the pool's ML-DSA-87 seed (0600)
	FeeBPS            uint16 `json:"fee_bps"`          // pool fee; default 0
	FeeNextBPS        uint16 `json:"fee_next_bps"`     // an announced fee change ...
	FeeNextFrom       string `json:"fee_next_from"`    // ... in force from this RFC 3339 time (empty: none)
	FeeNoticeDays     int    `json:"fee_notice_days"`  // published notice period for fee changes; default 30
	FeeTo             string `json:"fee_to"`           // fee recipient (required, also gets dust)
	WindowFactor      uint64 `json:"window_factor"`    // TIDES window = factor x network difficulty; default 8
	FloorDust         uint64 `json:"floor_dust"`       // payout floor in dust (required)
	ShareDifficulty   uint64 `json:"share_difficulty"` // default share difficulty
	MinShareDiff      uint64 `json:"min_share_difficulty"`
	PreviewShares     bool   `json:"preview_accept_shares"` // accept shares before the chain rule is active (they pay nothing)
	PollSeconds       int    `json:"poll_seconds"`
	PublicExplorerURL string `json:"public_explorer_url"`
}

// NetworkMaxFeeBPS is the chain's fee ceiling for every authorized pool (3 %).
const NetworkMaxFeeBPS = 300

// FeeAt is the fee in force at t: the announced change applies from its date.
func (c *Config) FeeAt(t time.Time) uint16 {
	if c.FeeNextFrom != "" {
		if from, err := time.Parse(time.RFC3339, c.FeeNextFrom); err == nil && !t.Before(from) {
			return c.FeeNextBPS
		}
	}
	return c.FeeBPS
}

// Validate refuses a config the pool must not start with.
func (c *Config) Validate() error {
	if c.WindowFactor == 0 {
		c.WindowFactor = 8
	}
	if c.PollSeconds == 0 {
		c.PollSeconds = 5
	}
	if _, err := pulse.ParseAddress(c.FeeTo); err != nil {
		return errors.New("config: fee_to (the fee recipient, a QSDM address) is required, even at 0 bps")
	}
	if c.FeeNoticeDays == 0 {
		c.FeeNoticeDays = 30
	}
	if c.FeeNoticeDays < 0 {
		return errors.New("config: fee_notice_days must not be negative")
	}
	if c.FeeBPS > NetworkMaxFeeBPS || c.FeeNextBPS > NetworkMaxFeeBPS {
		return fmt.Errorf("config: the network caps every authorized pool's fee at %d bps", NetworkMaxFeeBPS)
	}
	if c.FeeNextFrom != "" {
		if _, err := time.Parse(time.RFC3339, c.FeeNextFrom); err != nil {
			return errors.New("config: fee_next_from must be an RFC 3339 time")
		}
	}
	if c.ShareDifficulty == 0 || c.MinShareDiff == 0 || c.MinShareDiff > c.ShareDifficulty {
		return errors.New("config: share_difficulty and min_share_difficulty must be > 0, min <= default")
	}
	if !strings.HasPrefix(c.Listen, "127.0.0.1:") && !strings.HasPrefix(c.Listen, "[::1]:") {
		return errors.New("config: listen must be a loopback address (nginx fronts the pool)")
	}
	return nil
}

type session struct {
	Raw       string // the login as registered (the journal's form)
	Login     pulse.Login
	MinDiff   uint64
	FixedDiff uint64
	LastSeen  time.Time
}

type acceptedShare struct {
	Index      uint64
	Owner      pulse.Address
	Worker     string
	Difficulty uint64
	At         time.Time
	JobID      string
}

// BatchRecord is a signed settlement as the pool publishes it, with the
// window log anyone can recompute (pulse.RecomputeWindow) and the payouts the
// chain will make if it accepts the batch.
type BatchRecord struct {
	FeeBPS   uint16           `json:"fee_bps"`
	Target   uint64           `json:"window_target"`
	Window   []pulse.LogShare `json:"window_log"`
	Pooled   uint64           `json:"pooled_dust"`
	Expected []pulse.Payout   `json:"expected_payouts"`
	TxID     string           `json:"tx_id,omitempty"` // set once the node accepted the settle tx
	// Deferred counts the escrowed proofs this batch left for the next ones: a settle tx must fit the node's
	// payload limit (pulse.MaxTxPayload), so a backlog is settled oldest first over several blocks.
	Deferred int            `json:"deferred_proofs,omitempty"`
	Seq      uint64         `json:"seq"`
	Height   uint64         `json:"height"`
	BodyHex  string         `json:"body"`
	SigHex   string         `json:"signature"`
	Proofs   []string       `json:"proof_ids"`
	Weights  []pulse.Weight `json:"weights"`
	Created  time.Time      `json:"created"`
}

// batchSummary is what the pool keeps in memory of one settlement; the full record is in the archive.
type batchSummary struct {
	Seq, Height uint64
	Created     time.Time
	TxID        string
	FeeBPS      uint16
	Pooled      uint64
	Expected    []pulse.Payout
	Archive     int64 // offset + 1 in the archive; 0: none
}

// ChainStatus is what the pool knows of the producer.
type ChainStatus struct {
	Tip              uint64
	ActivationHeight uint64 // pulse_activation_height from /status; 0 = not configured
	PulseActive      bool   // pulse_active from /status: the node settles batches in the next block
	Pools            []ChainPool
	Seen             time.Time
	Err              string
}

// Active reports whether the chain pays PULSE settlements at the tip.
func (s ChainStatus) Active() bool { return s.PulseActive }

// ChainPool is one authorized pool in the node's manifest; every one gets the
// same rule (the network fee ceiling applies to all).
type ChainPool struct {
	ID        string `json:"id"`
	MaxFeeBPS uint16 `json:"max_fee_bps"`
}

// Pool is the server state. All methods are safe for concurrent use.
type Pool struct {
	cfg       Config
	key       *pulse.KeyPair
	jr        *Journal
	arch      *Archive // nil without a journal (tests)
	now       func() time.Time
	wmu       sync.Mutex // serializes record (journal append + apply) and compaction
	since     int        // journal events since the last compaction
	mu        sync.Mutex
	jobs      map[string]*Job
	order     []string
	dags      map[string]qsdmpow.DAG
	sess      map[string]*session
	seen      map[string]bool // job|nonce|count
	shares    []acceptedShare // oldest first
	proofs    map[string]pulse.Address
	batches   []batchSummary // oldest first
	batchAt   map[uint64]int // seq -> index in batches
	seq       uint64
	nextIndex uint64
	chainPool chainPoolState
	chain     ChainStatus
	fee       *FeeRecord // the published fee (nil: none recorded yet)
	stats     struct{ accepted, rejected, solutions uint64 }
}

const keepJobs = 16

// keepShares is how many accepted shares the pool keeps (the newest); a TIDES window is far smaller. It is also
// how many journal events pass between two compactions.
const keepShares = 200_000

// compactEvery is the number of journal events between two compactions (keepShares; tests lower it).
var compactEvery = keepShares

func newPool(cfg Config, key *pulse.KeyPair, jr *Journal) *Pool {
	return &Pool{cfg: cfg, key: key, jr: jr, now: time.Now, jobs: map[string]*Job{}, dags: map[string]qsdmpow.DAG{},
		sess: map[string]*session{}, seen: map[string]bool{}, proofs: map[string]pulse.Address{}, batchAt: map[uint64]int{}}
}

// New makes a pool; jr may be nil in tests. With a journal it loads the state by streaming the journal (memory
// stays bounded: batch window logs are never held), moves the full records of an older journal's accepted
// batches into the archive, and compacts the journal, checking that the compacted journal replays to the same state.
func New(cfg Config, key *pulse.KeyPair, jr *Journal) (*Pool, error) {
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	p := newPool(cfg, key, jr)
	if jr != nil {
		rep, err := p.load()
		if err != nil {
			return nil, fmt.Errorf("load journal: %w (%s)", err, rep)
		}
		log.Printf("journal loaded and compacted: %s", rep)
		if err := p.publishFee(); err != nil {
			p.Close()
			return nil, fmt.Errorf("config: %w", err)
		}
	}
	return p, nil
}

// Close closes the batch archive (the journal belongs to the caller).
func (p *Pool) Close() error {
	if p.arch != nil {
		return p.arch.Close()
	}
	return nil
}

// SetChain records the producer status.
func (p *Pool) SetChain(s ChainStatus) { p.mu.Lock(); p.chain = s; p.mu.Unlock() }

// AddJob installs a new job from the producer's work (idempotent per job ID).
func (p *Pool) AddJob(raw []byte) (*Job, error) {
	j, ws, root, err := NewJob(raw, p.cfg.WindowFactor)
	if err != nil {
		return nil, err
	}
	_ = ws
	p.mu.Lock()
	defer p.mu.Unlock()
	if old, ok := p.jobs[j.ID]; ok {
		return old, nil
	}
	if _, ok := p.dags[j.DAGKey]; !ok {
		var w ProducerWork
		_ = jsonUnmarshal(raw, &w)
		d, err := qsdmpow.NewInMemoryDAG(j.Epoch, root, w.DAGSize)
		if err != nil {
			return nil, err
		}
		if len(p.dags) >= 2 {
			p.dags = map[string]qsdmpow.DAG{}
		}
		p.dags[j.DAGKey] = d
	}
	p.jobs[j.ID] = j
	p.order = append(p.order, j.ID)
	for len(p.order) > keepJobs {
		old := p.order[0]
		p.order = p.order[1:]
		delete(p.jobs, old)
		for k := range p.seen {
			if strings.HasPrefix(k, old+"|") {
				delete(p.seen, k)
			}
		}
	}
	return j, nil
}

// CurrentJob is the newest job.
func (p *Pool) CurrentJob() *Job {
	p.mu.Lock()
	defer p.mu.Unlock()
	if len(p.order) == 0 {
		return nil
	}
	return p.jobs[p.order[len(p.order)-1]]
}

// ParseHints reads "d=<difficulty>" (fixed) and "md=<difficulty>" (minimum)
// from a comma-separated password field; other words are ignored.
func ParseHints(s string) (fixed, min uint64) {
	for _, f := range strings.FieldsFunc(s, func(r rune) bool { return r == ',' || r == ';' || r == ' ' }) {
		k, v, ok := strings.Cut(f, "=")
		if !ok {
			continue
		}
		n, err := strconv.ParseUint(v, 10, 64)
		if err != nil || n == 0 {
			continue
		}
		switch k {
		case "d":
			fixed = n
		case "md":
			min = n
		}
	}
	return
}

// Register checks that the caller holds the key of the payout address and
// opens a session. The signature is over RegisterDomain || login.
func (p *Pool) Register(login, pubHex, sigHex, password string) (string, error) {
	l, err := pulse.ParseLogin(login)
	if err != nil {
		return "", err
	}
	pb, err1 := hex.DecodeString(pubHex)
	sig, err2 := hex.DecodeString(sigHex)
	if err1 != nil || err2 != nil {
		return "", errors.New("public_key and signature must be hex")
	}
	pk, err := pulse.ParsePublicKey(pb)
	if err != nil {
		return "", err
	}
	if pulse.AddressOf(pk) != l.Address {
		return "", errors.New("the public key does not belong to the login's address")
	}
	if !pulse.Verify(pk, RegisterDomain, []byte(login), sig) {
		return "", errors.New("signature does not verify")
	}
	fixed, min := ParseHints(password)
	var tok [32]byte
	if _, err := rand.Read(tok[:]); err != nil {
		return "", err
	}
	id := hex.EncodeToString(tok[:])
	ev := Event{Type: "session", Session: id, Login: login, FixedDiff: fixed, MinDiff: min, At: p.now()}
	if err := p.record(ev); err != nil {
		return "", err
	}
	return id, nil
}

func (p *Pool) shareDiff(s *session, j *Job) uint64 {
	d := p.cfg.ShareDifficulty
	if s.MinDiff > d {
		d = s.MinDiff
	}
	if s.FixedDiff > 0 {
		d = s.FixedDiff
	}
	if d < p.cfg.MinShareDiff {
		d = p.cfg.MinShareDiff
	}
	if j != nil && d > j.NetDiff.Uint64() {
		d = j.NetDiff.Uint64()
	}
	return d
}

// WorkFor returns the job and share difficulty for a session.
func (p *Pool) WorkFor(token string) (*Job, uint64, error) {
	p.mu.Lock()
	s, ok := p.sess[token]
	p.mu.Unlock()
	if !ok {
		return nil, 0, errors.New("unknown session")
	}
	j := p.CurrentJob()
	if j == nil {
		return nil, 0, errors.New("no work yet")
	}
	return j, p.shareDiff(s, j), nil
}

// ShareResult is the answer to a share.
type ShareResult struct {
	Accepted        bool   `json:"accepted"`
	Reason          string `json:"reason,omitempty"`
	Difficulty      uint64 `json:"difficulty,omitempty"`
	NetworkSolution bool   `json:"network_solution,omitempty"`
	Preview         bool   `json:"preview"`
	// Receipt and ReceiptSig: the pool's ML-DSA-87 signature that this share
	// was counted (pulse.VerifyReceipt with the pool's public key from /info).
	Receipt    *pulse.Receipt `json:"receipt,omitempty"`
	ReceiptSig string         `json:"receipt_sig,omitempty"`
}

// SubmitShare checks a share: a known job, an allowed batch_root, the real
// Mesh3D hash under the session's share target, and no repeat.
func (p *Pool) SubmitShare(token, jobID, nonceHex string, batchCount uint32) (ShareResult, error) {
	p.mu.Lock()
	s, ok := p.sess[token]
	j := p.jobs[jobID]
	var dag qsdmpow.DAG
	if j != nil {
		dag = p.dags[j.DAGKey]
	}
	active := p.chain.Active()
	p.mu.Unlock()
	res := ShareResult{Preview: !active}
	if !ok {
		return res, errors.New("unknown session")
	}
	if !active && !p.cfg.PreviewShares {
		return p.reject(res, "the chain rule is not active yet; shares open at the activation height")
	}
	if j == nil || dag == nil {
		return p.reject(res, "unknown or stale job")
	}
	nb, err := hex.DecodeString(nonceHex)
	if err != nil || len(nb) != 16 {
		return p.reject(res, "nonce must be 16 hex bytes")
	}
	var nonce [16]byte
	copy(nonce[:], nb)
	var root [32]byte
	found := false
	for r, c := range j.Roots {
		if c == batchCount {
			root, found = r, true
		}
	}
	if !found {
		return p.reject(res, "batch_count is not allowed for this job")
	}
	key := fmt.Sprintf("%s|%x|%d", jobID, nonce, batchCount)
	diff := p.shareDiff(s, j)
	mix, err := qsdmpow.ComputeMixDigest(j.Header, nonce, dag)
	if err != nil {
		return p.reject(res, "dag")
	}
	h := qsdmpow.ProofPoWHash(j.Header, nonce, root, mix)
	st, _ := qsdmpow.TargetFromDifficulty(new(big.Int).SetUint64(diff))
	if !qsdmpow.MeetsTarget(h, st) {
		return p.reject(res, "above the share target")
	}
	p.mu.Lock()
	if p.seen[key] {
		p.mu.Unlock()
		return p.reject(res, "duplicate share")
	}
	p.seen[key] = true
	idx := p.nextIndex
	p.nextIndex++
	p.mu.Unlock()
	res.Accepted, res.Difficulty = true, diff
	res.NetworkSolution = qsdmpow.MeetsTarget(h, j.NetTarget)
	at := p.now()
	ev := Event{Type: "share", Session: token, Owner: string(s.Login.Address), Worker: s.Login.Worker, Difficulty: diff, JobID: jobID, Solution: res.NetworkSolution, At: at, Index: idx}
	if err := p.record(ev); err != nil {
		return res, err
	}
	rc := pulse.Receipt{Pool: p.key.ID(), Index: idx, Owner: s.Login.Address, Worker: s.Login.Worker, JobID: jobID,
		Nonce: hex.EncodeToString(nonce[:]), BatchCount: batchCount, Difficulty: diff, AtUnixMs: at.UnixMilli()}
	sig, err := pulse.SignReceipt(p.key, rc)
	if err != nil {
		return res, err
	}
	res.Receipt, res.ReceiptSig = &rc, sig
	return res, nil
}

func (p *Pool) reject(res ShareResult, why string) (ShareResult, error) {
	p.mu.Lock()
	p.stats.rejected++
	p.mu.Unlock()
	res.Reason = why
	return res, nil
}

// ReportProof records an accepted network proof of a member, to be pooled
// in the next settlement. The chain refuses any listed proof that the
// producer did not accept for an owner in the batch's weights.
func (p *Pool) ReportProof(token, proofID string) error {
	if len(proofID) == 0 || len(proofID) > pulse.MaxProofIDLen {
		return errors.New("proof_id length")
	}
	p.mu.Lock()
	s, ok := p.sess[token]
	_, dup := p.proofs[proofID]
	p.mu.Unlock()
	if !ok {
		return errors.New("unknown session")
	}
	if dup {
		return errors.New("proof already reported")
	}
	return p.record(Event{Type: "proof", Owner: string(s.Login.Address), ProofID: proofID, At: p.now()})
}

// Window returns the TIDES weights for target (newest shares first).
func (p *Pool) Window(target uint64) ([]pulse.Weight, uint64, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	ws := make([]pulse.WindowShare, 0, len(p.shares))
	for i := len(p.shares) - 1; i >= 0; i-- {
		ws = append(ws, pulse.WindowShare{Owner: p.shares[i].Owner, Difficulty: p.shares[i].Difficulty})
	}
	return pulse.TIDESWindow(ws, target)
}

// Settle builds and signs the settlement for height from the chain's escrow:
// the pool's unsettled escrowed proofs whose owners have weight in the window
// frozen in the newest job (the chain refuses any other). It refuses while the
// chain rule is not active. The record carries the window log, so anyone can
// recompute the weights, and the payouts the chain will make.
func (p *Pool) Settle(height uint64) (*BatchRecord, error) {
	p.mu.Lock()
	active := p.chain.Active()
	cs := p.chainPool
	p.mu.Unlock()
	if !active {
		return nil, errors.New("the chain rule is not active: no settlement before the activation height")
	}
	j := p.CurrentJob()
	if j == nil {
		return nil, errors.New("no job")
	}
	log, target := p.windowLog(j.WindowTarget)
	weights, _, err := pulse.RecomputeWindow(log, target)
	if err != nil {
		return nil, err
	}
	// Only on-chain members of this pool may be weight owners: the chain refuses a settlement naming anyone else,
	// so shares from an address that never joined (or has left) carry no weight in this batch.
	weights = memberWeights(weights, cs.Members)
	if len(weights) == 0 {
		return nil, nil
	}
	if len(weights) > pulse.MaxBatchWeights {
		return nil, errors.New("window has more members than one batch carries")
	}
	inWindow := map[pulse.Address]bool{}
	for _, w := range weights {
		inWindow[w.Owner] = true
	}
	var cands []EscrowedProof
	for _, e := range cs.Escrowed {
		if e.Height <= height && inWindow[pulse.Address(e.Owner)] {
			cands = append(cands, e)
		}
	}
	if len(cands) == 0 {
		return nil, nil
	}
	p.mu.Lock()
	seq := p.seq
	if cs.LastSeq > seq {
		seq = cs.LastSeq
	}
	seq++
	p.mu.Unlock()
	fee := p.cfg.FeeAt(p.now())
	b := &pulse.Batch{Version: pulse.BatchVersion, PoolID: p.key.ID(), Seq: seq, Height: height, FeeBPS: fee,
		FeeTo: pulse.Address(strings.ToLower(p.cfg.FeeTo)), FloorDust: p.cfg.FloorDust, Weights: weights}
	// The settle tx must fit the node's payload limit (pulse.MaxTxPayload): take the oldest escrowed proofs that
	// fit and leave the rest to the next blocks' batches.
	sort.Slice(cands, func(i, j int) bool {
		if cands[i].Height != cands[j].Height {
			return cands[i].Height < cands[j].Height
		}
		return cands[i].ProofID < cands[j].ProofID
	})
	var pending []string
	var pooled uint64
	bodyLen := pulse.BatchEncodedLen(b)
	for _, e := range cands {
		add := 2 + len(e.ProofID)
		if len(pending) == pulse.MaxBatchProofs || pulse.SettlePayloadLen(bodyLen+add) > pulse.MaxTxPayload {
			break
		}
		bodyLen += add
		pending = append(pending, e.ProofID)
		pooled += e.Dust
	}
	if len(pending) == 0 {
		return nil, fmt.Errorf("the window's %d weights alone fill the node's %d-byte PULSE payload limit", len(weights), pulse.MaxTxPayload)
	}
	sort.Strings(pending)
	b.ProofIDs = pending
	sb, err := pulse.SignBatch(p.key, b)
	if err != nil {
		return nil, err
	}
	if n := pulse.SettlePayloadLen(len(sb.Body)); n > pulse.MaxTxPayload {
		return nil, fmt.Errorf("settle seq %d: payload %d bytes is above the node's limit %d", seq, n, pulse.MaxTxPayload)
	}
	owed := map[pulse.Address]uint64{}
	for k, v := range cs.Owed {
		owed[pulse.Address(k)] = v
	}
	split, err := pulse.Split(pulse.SplitInput{Pooled: pooled, FeeBPS: fee, FeeTo: b.FeeTo, FloorDust: b.FloorDust,
		Weights: weights, Owed: owed, CapLeft: func(pulse.Address) uint64 { return ^uint64(0) }})
	if err != nil {
		return nil, err
	}
	// The record is journaled (and archived) only once the node accepts the settle tx (Poller.Submit): a batch
	// the node refuses leaves no trace but a log line, and the next block's batch replaces it.
	rec := BatchRecord{Seq: seq, Height: height, BodyHex: hex.EncodeToString(sb.Body), SigHex: hex.EncodeToString(sb.Sig),
		Proofs: pending, Weights: weights, Created: p.now(), FeeBPS: fee, Target: target, Window: log,
		Pooled: pooled, Expected: split.Payouts, Deferred: len(cands) - len(pending)}
	return &rec, nil
}

// accepted journals a batch the node accepted: the full record goes to the archive, the journal gets the slim
// record with the archive offset.
func (p *Pool) accepted(rec *BatchRecord) error {
	var ref int64
	if p.arch != nil {
		r, err := p.arch.Append(rec)
		if err != nil {
			return err
		}
		ref = r
	}
	slim := *rec
	slim.Window, slim.BodyHex, slim.SigHex, slim.Weights = nil, "", "", nil
	return p.record(Event{Type: "batch", Batch: &slim, Archive: ref, At: p.now()})
}

// windowLog is the newest-first share log that fills target (the published
// form of a settlement's window).
func (p *Pool) windowLog(target uint64) ([]pulse.LogShare, uint64) {
	p.mu.Lock()
	defer p.mu.Unlock()
	var out []pulse.LogShare
	var sum uint64
	for i := len(p.shares) - 1; i >= 0 && sum < target; i-- {
		s := p.shares[i]
		out = append(out, pulse.LogShare{Index: s.Index, Owner: s.Owner, Difficulty: s.Difficulty})
		sum += s.Difficulty
	}
	return out, target
}

func (p *Pool) record(ev Event) error {
	p.wmu.Lock()
	defer p.wmu.Unlock()
	if p.jr != nil {
		if err := p.jr.Append(ev); err != nil {
			return err
		}
	}
	p.apply(ev)
	if p.jr != nil {
		p.since++
		if p.since >= compactEvery {
			// The event is recorded either way; a failed compaction is tried again after as many events.
			p.since = 0
			if rep, err := p.compactLocked(""); err != nil {
				log.Printf("journal compaction failed (the journal is unchanged): %v", err)
			} else {
				log.Printf("journal compacted: %s", rep)
			}
		}
	}
	return nil
}

// apply changes state for one event (also used by journal replay).
func (p *Pool) apply(ev Event) {
	p.mu.Lock()
	defer p.mu.Unlock()
	switch ev.Type {
	case "session":
		l, err := pulse.ParseLogin(ev.Login)
		if err == nil {
			p.sess[ev.Session] = &session{Raw: ev.Login, Login: l, FixedDiff: ev.FixedDiff, MinDiff: ev.MinDiff, LastSeen: ev.At}
		}
	case "share":
		if ev.Index >= p.nextIndex {
			p.nextIndex = ev.Index + 1
		}
		p.shares = append(p.shares, acceptedShare{Index: ev.Index, Owner: pulse.Address(ev.Owner), Worker: ev.Worker, Difficulty: ev.Difficulty, At: ev.At, JobID: ev.JobID})
		p.stats.accepted++
		if ev.Solution {
			p.stats.solutions++
		}
		if s := p.sess[ev.Session]; s != nil {
			s.LastSeen = ev.At
		}
		if len(p.shares) > keepShares {
			// Reslice, do not copy: copying 200,000 shares on every share past the bound made a replay of a
			// journal with more shares quadratic (minutes for the 2026-12-01 journal). The next append that
			// outgrows the backing array copies only the kept shares, so the dropped ones are freed then.
			p.shares = p.shares[len(p.shares)-keepShares:]
		}
	case "proof":
		p.proofs[ev.ProofID] = pulse.Address(ev.Owner)
	case "submitted": // journals before 2026-12-01: the node's tx ID for an earlier batch event
		if i, ok := p.batchAt[ev.Seq]; ok {
			p.batches[i].TxID = ev.TxID
		}
	case "batch":
		if b := ev.Batch; b != nil {
			if b.Seq > p.seq {
				p.seq = b.Seq
			}
			for _, id := range b.Proofs {
				p.proofs[id] = "" // settled: kept so it cannot be reported again
			}
			// Only the summary stays in memory; window logs, bodies and signatures live in the archive.
			p.batchAt[b.Seq] = len(p.batches)
			p.batches = append(p.batches, batchSummary{Seq: b.Seq, Height: b.Height, Created: b.Created, TxID: b.TxID,
				FeeBPS: b.FeeBPS, Pooled: b.Pooled, Expected: b.Expected, Archive: ev.Archive})
		}
	case "fee":
		p.fee = ev.Fee
	case "meta": // a compacted journal's counters
		p.nextIndex, p.seq, p.stats.accepted, p.stats.solutions = ev.Index, ev.Seq, ev.Accepted, ev.Solutions
	}
}
