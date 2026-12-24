package pool

import (
	"strings"
	"testing"
	"time"
)

func feeConfig(bps, next uint16, from string, notice int) *Config {
	return &Config{Listen: "127.0.0.1:1", FeeTo: strings.Repeat("f", 64), FloorDust: 1, ShareDifficulty: 2, MinShareDiff: 1,
		FeeBPS: bps, FeeNextBPS: next, FeeNextFrom: from, FeeNoticeDays: notice}
}

func TestFeeNotice(t *testing.T) {
	now := time.Date(2026, 12, 25, 12, 0, 0, 0, time.UTC)
	at := func(days int) string { return now.AddDate(0, 0, days).Format(time.RFC3339) }
	plain := FeeRecord{BPS: 100, NoticeDays: 30}
	announced := FeeRecord{BPS: 100, NextBPS: 200, NextFrom: at(10), NoticeDays: 30}
	past := FeeRecord{BPS: 100, NextBPS: 200, NextFrom: at(-1), NoticeDays: 30}
	for _, c := range []struct {
		name string
		old  FeeRecord
		cfg  *Config
		ok   bool
	}{
		{"unchanged", plain, feeConfig(100, 0, "", 30), true},
		{"raised at once", plain, feeConfig(200, 0, "", 30), false},
		{"lowered at once", plain, feeConfig(50, 0, "", 30), false},
		{"announced 30 days ahead", plain, feeConfig(100, 200, at(30), 30), true},
		{"announced 29 days ahead", plain, feeConfig(100, 200, at(29), 30), false},
		{"announced for a past date", plain, feeConfig(100, 200, at(-1), 30), false},
		{"notice shortened", plain, feeConfig(100, 200, at(2), 1), false},
		{"notice shortened alone", plain, feeConfig(100, 0, "", 7), false},
		{"notice made longer", plain, feeConfig(100, 0, "", 60), true},
		{"announced change kept", announced, feeConfig(100, 200, at(10), 30), true},
		{"announced change later", announced, feeConfig(100, 200, at(12), 30), true},
		{"announced change sooner", announced, feeConfig(100, 200, at(9), 30), false},
		{"announced change made bigger", announced, feeConfig(100, 300, at(10), 30), false},
		{"announced change withdrawn", announced, feeConfig(100, 0, "", 30), true},
		{"announced change taken early", announced, feeConfig(200, 0, "", 30), false},
		{"in force, config as announced", past, feeConfig(100, 200, at(-1), 30), true},
		{"in force, config tidied", past, feeConfig(200, 0, "", 30), true},
		{"in force, back to the old fee", past, feeConfig(100, 0, "", 30), false},
	} {
		if err := checkFeeNotice(c.old, c.cfg, now); (err == nil) != c.ok {
			t.Errorf("%s: %v", c.name, err)
		}
	}
	if err := feeConfig(100, 0, "", -1).Validate(); err == nil {
		t.Error("a negative notice was accepted")
	}
}

// The published fee is in the journal, so it holds across restarts and compactions.
func TestFeeNoticeHoldsAcrossRestarts(t *testing.T) {
	dir := t.TempDir()
	start := func(cfg *Config) error {
		t.Helper()
		jr, err := OpenJournal(dir)
		if err != nil {
			t.Fatal(err)
		}
		defer jr.Close()
		p, err := New(*cfg, nil, jr)
		if err != nil {
			return err
		}
		return p.Close()
	}
	soon := time.Now().UTC().AddDate(0, 0, 5).Format(time.RFC3339)
	later := time.Now().UTC().AddDate(0, 0, 31).Format(time.RFC3339)
	if err := start(feeConfig(100, 0, "", 0)); err != nil { // the first start records what the config says
		t.Fatal(err)
	}
	for i := 0; i < 3; i++ { // each start compacts the journal
		if err := start(feeConfig(300, 0, "", 0)); err == nil || !strings.Contains(err.Error(), "without notice") {
			t.Fatalf("start %d with another fee: %v", i, err)
		}
		if err := start(feeConfig(100, 300, soon, 0)); err == nil || !strings.Contains(err.Error(), "sooner than the published notice") {
			t.Fatalf("start %d with a change in 5 days: %v", i, err)
		}
		if err := start(feeConfig(100, 0, "", 0)); err != nil {
			t.Fatalf("start %d unchanged: %v", i, err)
		}
	}
	if err := start(feeConfig(100, 300, later, 0)); err != nil {
		t.Fatalf("a change in 31 days: %v", err)
	}
	if err := start(feeConfig(100, 300, soon, 0)); err == nil {
		t.Fatal("the announced change was moved to an earlier date")
	}
}
