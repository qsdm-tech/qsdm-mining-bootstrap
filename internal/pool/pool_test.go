package pool

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/qsdm-tech/qsdm-mining-bootstrap/internal/qsdmpow"
	"github.com/qsdm-tech/qsdm-mining-bootstrap/pulse"
)

var liveWork = func() []byte {
	b, err := os.ReadFile("../qsdmpow/testdata/live-work-20261116.json")
	if err != nil {
		panic(err)
	}
	return b
}()

// fakeProducer serves /status, /mining/work and the PULSE routes like the
// QSDM producer (release rc1114): it checks every settle envelope's signature with
// the shared signing bytes and records it.
type fakeProducer struct {
	tip, act     uint64
	escrowed     []EscrowedProof
	members      []string
	pool         string
	noList       bool // the node does not list members (before rc1116): the pool asks /pulse/member
	legacyStatus bool
	nonce        uint64
	submitted    []pulse.Envelope
	refuse       string // answer every settle with this 422 message
	lastSeq      uint64
}

func (f *fakeProducer) listed() []string {
	if f.noList {
		return nil
	}
	return f.members
}

func (f *fakeProducer) active() bool { return f.act > 0 && f.tip+1 >= f.act }

func (f *fakeProducer) handler() http.Handler {
	m := http.NewServeMux()
	m.HandleFunc("/api/v1/status", func(w http.ResponseWriter, _ *http.Request) {
		if f.legacyStatus {
			fmt.Fprintf(w, `{"chain_tip":%d,"pulse_activation_height":%d,"pulse_active":%v}`, f.tip, f.act, f.active())
			return
		}
		fmt.Fprintf(w, `{"chain_tip":%d,"consensus_auth":{"pulse_activation_height":%d,"pulse_active":%v}}`, f.tip, f.act, f.active())
	})
	m.HandleFunc("/api/v1/mining/work", func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write(liveWork) })
	m.HandleFunc("/api/v1/pulse/state", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{"active": f.active(),
			"pools": []ChainPool{{ID: r.URL.Query().Get("pool"), MaxFeeBPS: 300}},
			"pool":  chainPoolState{LastSeq: f.lastSeq, Escrowed: f.escrowed, AccountNonce: f.nonce, AccountPresent: true, Members: f.listed()}})
	})
	m.HandleFunc("/api/v1/pulse/member", func(w http.ResponseWriter, r *http.Request) {
		o := r.URL.Query().Get("owner")
		for _, x := range f.members {
			if x == o {
				fmt.Fprintf(w, `{"member":true,"owner":%q,"pool":%q}`, o, f.pool)
				return
			}
		}
		fmt.Fprintf(w, `{"member":false,"owner":%q,"pool":""}`, o)
	})
	m.HandleFunc("/api/v1/pulse/submit-signed", func(w http.ResponseWriter, r *http.Request) {
		var env pulse.Envelope
		if err := json.NewDecoder(r.Body).Decode(&env); err != nil {
			http.Error(w, err.Error(), 400)
			return
		}
		pkb, _ := hex.DecodeString(env.PublicKey)
		pk, err := pulse.ParsePublicKey(pkb)
		sig, _ := hex.DecodeString(env.Signature)
		if err != nil || string(pulse.AddressOf(pk)) != env.Sender || env.Nonce != f.nonce ||
			!pulse.Verify(pk, "", pulse.TxSigningBytes(env.Sender, env.Nonce, env.Fee, env.Payload), sig) {
			http.Error(w, "bad envelope", 422)
			return
		}
		// The node's chain.DecodePulseTx: a payload over 64 KiB is malformed (pkg/chain/pulse_state.go).
		if len(env.Payload) == 0 || len(env.Payload) > 64<<10 {
			http.Error(w, `{"message":"pulse: malformed PULSE transaction"}`, 422)
			return
		}
		if f.refuse != "" {
			http.Error(w, f.refuse, 422)
			return
		}
		f.nonce++
		f.submitted = append(f.submitted, env)
		fmt.Fprintf(w, `{"tx_id":"pulse-%s-%d","status":"accepted"}`, env.Sender, env.Nonce)
	})
	return m
}

func feeAddr() string { return strings.Repeat("f", 64) }

func TestPollerTracksPulseActivation(t *testing.T) {
	for _, tc := range []struct {
		name   string
		legacy bool
	}{{"consensus_auth", false}, {"top_level", true}} {
		t.Run(tc.name, func(t *testing.T) {
			p, _, producer, poller, _ := newTestPool(t, false)
			producer.legacyStatus = tc.legacy
			producer.act = 1_210_000
			producer.tip = producer.act - 2
			for _, want := range []struct {
				mode   string
				active bool
			}{{"preview", false}, {"active", true}} {
				if err := poller.Once(context.Background()); err != nil {
					t.Fatal(err)
				}
				mode, status := p.mode()
				if mode != want.mode || status.Active() != want.active || status.ActivationHeight != producer.act || len(status.Pools) != 1 {
					t.Fatalf("tip %d: got mode %q and status %+v, want %q at activation height %d with one pool",
						producer.tip, mode, status, want.mode, producer.act)
				}
				producer.tip++
			}
		})
	}
}

func newTestPool(t *testing.T, preview bool) (*Pool, *pulse.KeyPair, *fakeProducer, *Poller, string) {
	t.Helper()
	k, _ := pulse.NewKeyPair()
	dir := t.TempDir()
	jr, err := OpenJournal(dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { jr.Close() })
	cfg := Config{Listen: "127.0.0.1:0", FeeTo: feeAddr(), FloorDust: 1_000_000, ShareDifficulty: 64, MinShareDiff: 16, PreviewShares: preview}
	p, err := New(cfg, k, jr)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { p.Close() })
	fp := &fakeProducer{tip: 1_118_166, pool: string(k.ID())}
	srv := httptest.NewServer(fp.handler())
	t.Cleanup(srv.Close)
	pl := &Poller{Pool: p, API: srv.URL + "/api/v1", Client: srv.Client()}
	if err := pl.Once(context.Background()); err != nil {
		t.Fatal(err)
	}
	return p, k, fp, pl, dir
}

type miner struct {
	k     *pulse.KeyPair
	login string
	tok   string
}

func register(t *testing.T, h http.Handler, worker, password string) *miner {
	t.Helper()
	k, _ := pulse.NewKeyPair()
	login := string(k.ID()) + "." + worker
	sig, _ := k.Sign(RegisterDomain, []byte(login))
	body, _ := json.Marshal(map[string]string{"login": login, "password": password,
		"public_key": hex.EncodeToString(k.Pub.Bytes()), "signature": hex.EncodeToString(sig)})
	rr := httptest.NewRecorder()
	h.ServeHTTP(rr, httptest.NewRequest("POST", "/pool/api/v1/register", bytes.NewReader(body)))
	if rr.Code != 200 {
		t.Fatalf("register: %d %s", rr.Code, rr.Body)
	}
	var out struct{ Session string }
	_ = json.Unmarshal(rr.Body.Bytes(), &out)
	return &miner{k: k, login: login, tok: out.Session}
}

// mine finds a nonce meeting diff for the job, the way a miner would.
func mine(t *testing.T, p *Pool, j *Job, diff uint64, start uint64) ([16]byte, uint64) {
	t.Helper()
	p.mu.Lock()
	dag := p.dags[j.DAGKey]
	p.mu.Unlock()
	var root [32]byte
	for r := range j.Roots {
		root = r
	}
	tg, _ := qsdmpow.TargetFromDifficulty(new(big.Int).SetUint64(diff))
	for n := start; n < start+2_000_000; n++ {
		var nonce [16]byte
		binary.BigEndian.PutUint64(nonce[8:], n)
		mix, _ := qsdmpow.ComputeMixDigest(j.Header, nonce, dag)
		if qsdmpow.MeetsTarget(qsdmpow.ProofPoWHash(j.Header, nonce, root, mix), tg) {
			return nonce, n + 1
		}
	}
	t.Fatal("no share found")
	return [16]byte{}, 0
}

func share(t *testing.T, h http.Handler, m *miner, job string, nonce [16]byte, count uint32) ShareResult {
	t.Helper()
	body, _ := json.Marshal(map[string]any{"job_id": job, "nonce": hex.EncodeToString(nonce[:]), "batch_count": count})
	req := httptest.NewRequest("POST", "/pool/api/v1/shares", bytes.NewReader(body))
	req.Header.Set("Authorization", "Bearer "+m.tok)
	rr := httptest.NewRecorder()
	h.ServeHTTP(rr, req)
	var out ShareResult
	_ = json.Unmarshal(rr.Body.Bytes(), &out)
	return out
}

func TestRegisterRefusesForeignAddress(t *testing.T) {
	p, _, _, _, _ := newTestPool(t, true)
	a, _ := pulse.NewKeyPair()
	b, _ := pulse.NewKeyPair()
	login := string(a.ID())
	sig, _ := b.Sign(RegisterDomain, []byte(login))
	if _, err := p.Register(login, hex.EncodeToString(b.Pub.Bytes()), hex.EncodeToString(sig), ""); err == nil {
		t.Fatal("registered someone else's address")
	}
	sig, _ = a.Sign(RegisterDomain, []byte(login+"x"))
	if _, err := p.Register(login, hex.EncodeToString(a.Pub.Bytes()), hex.EncodeToString(sig), ""); err == nil {
		t.Fatal("accepted a signature over other words")
	}
}

func TestEndToEndPreviewThenSettlement(t *testing.T) {
	p, key, fp, pl, dir := newTestPool(t, true)
	h := p.Handler()
	alice := register(t, h, "rig1", "md=128")
	bob := register(t, h, "gpu", "")
	j := p.CurrentJob()
	var count uint32
	for _, c := range j.Roots {
		count = c
	}
	// Preview: shares count for stats, Settle refuses.
	n1, next := mine(t, p, j, 128, 0)
	r := share(t, h, alice, j.ID, n1, count)
	if !r.Accepted || !r.Preview || r.Difficulty != 128 {
		t.Fatalf("%+v", r)
	}
	if r2 := share(t, h, alice, j.ID, n1, count); r2.Accepted || r2.Reason != "duplicate share" {
		t.Fatalf("duplicate: %+v", r2)
	}
	if r3 := share(t, h, alice, j.ID, n1, count+1); r3.Accepted {
		t.Fatalf("other batch_count accepted: %+v", r3)
	}
	n2, _ := mine(t, p, j, 64, next)
	if r := share(t, h, bob, j.ID, n2, count); !r.Accepted || r.Difficulty != 64 {
		t.Fatalf("%+v", r)
	}
	if _, err := p.Settle(1_118_167); err == nil {
		t.Fatal("settled before the activation height")
	}
	// Each accepted share carries the pool's signed receipt.
	pub := hex.EncodeToString(key.Pub.Bytes())
	if r.Receipt == nil || !pulse.VerifyReceipt(pub, *r.Receipt, r.ReceiptSig) || r.Receipt.Owner != alice.k.ID() {
		t.Fatalf("share receipt %+v", r.Receipt)
	}
	// The chain rule turns on; alice's mined reward of 3 CELL is escrowed.
	fp.act, fp.tip = 1_118_160, 1_118_170
	fp.members = []string{string(alice.k.ID()), string(bob.k.ID())}
	fp.escrowed = []EscrowedProof{{ProofID: "proof-a", Owner: string(alice.k.ID()), Dust: 300_000_000, Height: 1_118_165},
		// carol has no shares in the window: the chain would refuse her proof, so the pool must not list it
		{ProofID: "proof-c", Owner: strings.Repeat("c", 64), Dust: 100_000_000, Height: 1_118_165}}
	if err := p.ReportProof(alice.tok, "proof-a"); err != nil {
		t.Fatal(err)
	}
	if err := p.ReportProof(bob.tok, "proof-a"); err == nil {
		t.Fatal("a proof was reported twice")
	}
	if err := pl.Once(context.Background()); err != nil {
		t.Fatal(err)
	}
	recs, err := p.Batches(0, 100)
	if err != nil {
		t.Fatal(err)
	}
	nb := len(recs)
	var rec BatchRecord
	if nb > 0 {
		rec = recs[0]
	}
	if nb != 1 || rec.Seq != 1 || len(rec.Weights) != 2 {
		t.Fatalf("batches %d %+v", nb, rec)
	}
	// Submitted to the node as a signed settle tx; the record keeps the tx ID.
	if len(fp.submitted) != 1 || rec.TxID == "" {
		t.Fatalf("submitted %d, tx id %q", len(fp.submitted), rec.TxID)
	}
	// Anyone can recompute the weights from the published window log.
	rw, _, err := pulse.RecomputeWindow(rec.Window, rec.Target)
	if err != nil || len(rw) != len(rec.Weights) || rw[0] != rec.Weights[0] || rw[1] != rec.Weights[1] {
		t.Fatalf("recomputed window %v vs %v (%v)", rw, rec.Weights, err)
	}
	// Expected payouts: 3 CELL split 128:64 (fee 0 in this test).
	exp := map[pulse.Address]uint64{}
	for _, py := range rec.Expected {
		exp[py.To] = py.Amount
	}
	if exp[alice.k.ID()] != 200_000_000 || exp[bob.k.ID()] != 100_000_000 {
		t.Fatalf("expected payouts %v", exp)
	}
	// Per-address stats and CSV need no account.
	st := p.Address(bob.k.ID())
	if len(st.Workers) != 1 || st.Workers[0].Worker != "gpu" || st.ExpectedDust != 100_000_000 || st.WindowWeight != 64 {
		t.Fatalf("bob stats %+v", st)
	}
	rr := httptest.NewRecorder()
	h.ServeHTTP(rr, httptest.NewRequest("GET", "/pool/api/v1/address/"+string(bob.k.ID())+"/payouts.csv", nil))
	if rr.Code != 200 || !strings.Contains(rr.Body.String(), "1.00000000,member,"+rec.TxID) {
		t.Fatalf("payouts csv %d %q", rr.Code, rr.Body.String())
	}
	body, _ := hex.DecodeString(rec.BodyHex)
	sig, _ := hex.DecodeString(rec.SigHex)
	if !pulse.Verify(key.Pub, pulse.BatchDomain, body, sig) {
		t.Fatal("batch signature")
	}
	b, err := pulse.DecodeBatch(body)
	if err != nil || b.FeeBPS != 0 || string(b.FeeTo) != feeAddr() || len(b.ProofIDs) != 1 || b.ProofIDs[0] != "proof-a" {
		t.Fatalf("%v %+v", err, b)
	}
	got := map[pulse.Address]uint64{}
	for _, w := range b.Weights {
		got[w.Owner] = w.Weight
	}
	if got[alice.k.ID()] != 128 || got[bob.k.ID()] != 64 {
		t.Fatalf("weights %v", got)
	}
	// Restart from the journal: same window, same sequence, proof stays settled.
	p.Close()
	p.jr.Close()
	jr2, err := OpenJournal(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer jr2.Close()
	p2, err := New(p.cfg, key, jr2)
	if err != nil {
		t.Fatal(err)
	}
	defer p2.Close()
	p2.mu.Lock()
	ok := p2.seq == 1 && len(p2.shares) == 2 && p2.proofs["proof-a"] == "" && len(p2.sess) == 2
	p2.mu.Unlock()
	if !ok {
		t.Fatal("journal replay lost state")
	}
	if recs2, err := p2.Batches(0, 100); err != nil || len(recs2) != 1 || recs2[0].TxID != rec.TxID || len(recs2[0].Window) != len(rec.Window) || recs2[0].BodyHex != rec.BodyHex {
		t.Fatalf("archived batch after restart: %v %+v", err, recs2)
	}
	if err := p2.ReportProof(alice.tok, "proof-a"); err == nil {
		t.Fatal("a settled proof was reported again after restart")
	}
}

func TestPreviewWithoutSharesRefuses(t *testing.T) {
	p, _, _, _, _ := newTestPool(t, false)
	h := p.Handler()
	m := register(t, h, "w", "")
	j := p.CurrentJob()
	n, _ := mine(t, p, j, 64, 0)
	var count uint32
	for _, c := range j.Roots {
		count = c
	}
	if r := share(t, h, m, j.ID, n, count); r.Accepted || !strings.Contains(r.Reason, "not active") {
		t.Fatalf("%+v", r)
	}
}

func TestInfoIsHonestInPreview(t *testing.T) {
	p, _, _, _, _ := newTestPool(t, true)
	rr := httptest.NewRecorder()
	p.Handler().ServeHTTP(rr, httptest.NewRequest("GET", "/pool/api/v1/info", nil))
	var info map[string]any
	_ = json.Unmarshal(rr.Body.Bytes(), &info)
	if info["mode"] != "preview" || !strings.Contains(info["note"].(string), "pay nothing") || info["fee_bps"].(float64) != 0 {
		t.Fatalf("%v", info)
	}
}

func TestConfigRefusesMissingFeeRecipient(t *testing.T) {
	c := Config{Listen: "127.0.0.1:1", ShareDifficulty: 1, MinShareDiff: 1}
	if err := c.Validate(); err == nil {
		t.Fatal("started without a fee recipient")
	}
	c.FeeTo = feeAddr()
	c.Listen = "0.0.0.0:1"
	if err := c.Validate(); err == nil {
		t.Fatal("listened beyond loopback")
	}
}

func TestHintsAndJobChecks(t *testing.T) {
	if f, m := ParseHints("x,d=512,md=64"); f != 512 || m != 64 {
		t.Fatal(f, m)
	}
	bad := bytes.Replace(liveWork, []byte(`"workset_root":"c`), []byte(`"workset_root":"d`), 1)
	if _, _, _, err := NewJob(bad, 8); err == nil {
		t.Fatal("a work-set that does not match its root was accepted")
	}
	j, _, _, err := NewJob(liveWork, 8)
	if err != nil || j.WindowTarget != 8*16777216 {
		t.Fatal(err, j.WindowTarget)
	}
	_ = time.Now
}

// Shares from an address that never joined carry no weight, also against a node that does not list members yet
// (the pool asks /pulse/member owner by owner): the settlement pays only the pool's members.
func TestSettlementWeightsOnlyMembers(t *testing.T) {
	for _, noList := range []bool{false, true} {
		p, _, fp, pl, _ := newTestPool(t, true)
		h := p.Handler()
		alice := register(t, h, "rig1", "md=128")
		bob := register(t, h, "gpu", "")
		j := p.CurrentJob()
		var count uint32
		for _, c := range j.Roots {
			count = c
		}
		n1, next := mine(t, p, j, 128, 0)
		if r := share(t, h, alice, j.ID, n1, count); !r.Accepted {
			t.Fatalf("%+v", r)
		}
		n2, _ := mine(t, p, j, 64, next)
		if r := share(t, h, bob, j.ID, n2, count); !r.Accepted {
			t.Fatalf("%+v", r)
		}
		fp.act, fp.tip = 1_118_160, 1_118_170
		fp.noList = noList
		fp.members = []string{string(alice.k.ID())} // bob never joined
		fp.escrowed = []EscrowedProof{{ProofID: "proof-a", Owner: string(alice.k.ID()), Dust: 300_000_000, Height: 1_118_165}}
		if err := p.ReportProof(alice.tok, "proof-a"); err != nil {
			t.Fatal(err)
		}
		if err := pl.Once(context.Background()); err != nil {
			t.Fatal(err)
		}
		recs, err := p.Batches(0, 100)
		if err != nil || len(recs) != 1 {
			t.Fatalf("noList=%v: batches %d (%v)", noList, len(recs), err)
		}
		rec := recs[0]
		if len(rec.Weights) != 1 || rec.Weights[0].Owner != alice.k.ID() {
			t.Fatalf("noList=%v: weights %v, want alice only", noList, rec.Weights)
		}
		for _, py := range rec.Expected {
			if py.To == bob.k.ID() {
				t.Fatalf("noList=%v: the non-member is paid %d", noList, py.Amount)
			}
		}
	}
}
