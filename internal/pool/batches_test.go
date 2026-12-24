package pool

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/qsdm-tech/qsdm-mining-bootstrap/pulse"
)

// 250 batches of the live pool's size: the list is small and can be read page
// by page, and one batch is still served in full.
func TestBatchesArePagedAndSmall(t *testing.T) {
	k, err := pulse.NewKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	jr, err := OpenJournal(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer jr.Close()
	p, err := New(Config{Listen: "127.0.0.1:1", FeeTo: feeAddr(), FloorDust: 1, ShareDifficulty: 2, MinShareDiff: 1, DataDir: dir}, k, jr)
	if err != nil {
		t.Fatal(err)
	}
	defer p.Close()
	owner := pulse.Address(strings.Repeat("a", 64))
	const total, entries = 250, 500
	window := make([]pulse.LogShare, entries)
	for i := range window {
		window[i] = pulse.LogShare{Index: uint64(entries - i), Owner: owner, Difficulty: 65536}
	}
	want := map[uint64]BatchRecord{}
	for seq := uint64(1); seq <= total; seq++ {
		rec := BatchRecord{Seq: seq, Height: 1_300_000 + seq, FeeBPS: 100, Target: 1 << 27, Window: window, Pooled: 300_000_000,
			Expected: []pulse.Payout{{To: owner, Amount: 297_000_000, Kind: "member"}}, BodyHex: strings.Repeat("ab", 400),
			SigHex: strings.Repeat("cd", 4627), Proofs: []string{fmt.Sprintf("p%d", seq)}, TxID: fmt.Sprintf("tx-%d", seq),
			Weights: []pulse.Weight{{Owner: owner, Weight: 9}}, Created: time.Date(2026, 12, 25, 0, 0, int(seq), 0, time.UTC)}
		if err := p.accepted(&rec); err != nil {
			t.Fatal(err)
		}
		want[seq] = rec
	}
	h := p.Handler()
	get := func(path string, code int, v any) int {
		t.Helper()
		w := httptest.NewRecorder()
		h.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/pool/api/v1"+path, nil))
		if w.Code != code {
			t.Fatalf("GET %s: status %d, want %d: %s", path, w.Code, code, w.Body)
		}
		size := w.Body.Len()
		if v != nil {
			if err := json.Unmarshal(w.Body.Bytes(), v); err != nil {
				t.Fatalf("GET %s: %v", path, err)
			}
		}
		return size
	}
	type page struct {
		Batches []struct {
			BatchRecord
			WindowEntries int `json:"window_entries"`
		} `json:"batches"`
	}

	for path, n := range map[string]int{"/batches": 20, "/batches?limit=1": 1, "/batches?limit=100": 100, "/batches?limit=99999": 100,
		"/batches?from=241": 10, "/batches?from=251": 0} {
		var got page
		size := get(path, 200, &got)
		if len(got.Batches) != n {
			t.Errorf("GET %s: %d batches, want %d", path, len(got.Batches), n)
		}
		if max := 1024 + n*12*1024; size > max {
			t.Errorf("GET %s: %d bytes, want at most %d", path, size, max)
		}
		for _, b := range got.Batches {
			full := want[b.Seq]
			if b.Window != nil || b.WindowEntries != entries {
				t.Fatalf("GET %s: batch %d lists %d window entries and says %d", path, b.Seq, len(b.Window), b.WindowEntries)
			}
			full.Window = nil
			if !reflect.DeepEqual(b.BatchRecord, full) {
				t.Fatalf("GET %s: batch %d is not the settled one", path, b.Seq)
			}
		}
	}

	// Following the last number reads every batch once.
	next, seen := uint64(0), 0
	for {
		var got page
		get(fmt.Sprintf("/batches?from=%d&limit=60", next), 200, &got)
		if len(got.Batches) == 0 {
			break
		}
		for _, b := range got.Batches {
			if b.Seq != uint64(seen)+1 {
				t.Fatalf("batch %d after %d", b.Seq, seen)
			}
			seen++
		}
		next = got.Batches[len(got.Batches)-1].Seq + 1
	}
	if seen != total {
		t.Fatalf("paging read %d batches, want %d", seen, total)
	}

	var one struct {
		Batch BatchRecord `json:"batch"`
	}
	get("/batches/7", 200, &one)
	if !reflect.DeepEqual(one.Batch, want[7]) {
		t.Fatal("GET /batches/7 is not the full settled batch")
	}
	get("/batches/251", 404, nil)
	for _, bad := range []string{"/batches/x", "/batches?limit=0", "/batches?limit=-1", "/batches?from=x"} {
		get(bad, 400, nil)
	}
}
