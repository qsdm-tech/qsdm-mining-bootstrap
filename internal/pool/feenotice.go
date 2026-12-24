package pool

import (
	"fmt"
	"time"
)

// FeeRecord is the fee the pool has published. The journal keeps it, so a restart
// with another fee can be checked against the notice members were promised.
type FeeRecord struct {
	BPS        uint16 `json:"bps"`
	NextBPS    uint16 `json:"next_bps,omitempty"`  // an announced change ...
	NextFrom   string `json:"next_from,omitempty"` // ... in force from this RFC 3339 time (empty: none)
	NoticeDays int    `json:"notice_days"`
}

func feeRecord(c *Config) FeeRecord {
	r := FeeRecord{BPS: c.FeeBPS, NoticeDays: c.FeeNoticeDays}
	if c.FeeNextFrom != "" {
		r.NextBPS, r.NextFrom = c.FeeNextBPS, c.FeeNextFrom
	}
	return r
}

// pending is the change announced for after now, if there is one.
func (r FeeRecord) pending(now time.Time) (from time.Time, ok bool) {
	if r.NextFrom == "" {
		return from, false
	}
	from, err := time.Parse(time.RFC3339, r.NextFrom)
	return from, err == nil && now.Before(from)
}

// at is the fee in force at now.
func (r FeeRecord) at(now time.Time) uint16 {
	if _, waiting := r.pending(now); r.NextFrom != "" && !waiting {
		return r.NextBPS
	}
	return r.BPS
}

// checkFeeNotice refuses a config whose fee changes sooner than the notice the pool
// has published (old, from the journal). Allowed: an announced change that has
// taken effect, a new change announced at least the notice ahead, the same change
// at a later date, and withdrawing an announced change before its date.
func checkFeeNotice(old FeeRecord, c *Config, now time.Time) error {
	r := feeRecord(c)
	if r.NoticeDays < old.NoticeDays {
		return fmt.Errorf("fee_notice_days is %d, but the pool has published a notice of %d days: it cannot be shortened", r.NoticeDays, old.NoticeDays)
	}
	if was, is := old.at(now), r.at(now); is != was {
		return fmt.Errorf("the fee in force is %d bps and the config sets %d bps now, without notice: keep fee_bps at %d and announce the change with fee_next_bps and fee_next_from, at least %d days ahead",
			was, is, was, old.NoticeDays)
	}
	from, ok := r.pending(now)
	if !ok || r.NextBPS == r.at(now) {
		return nil
	}
	if oldFrom, ok := old.pending(now); ok && old.NextBPS == r.NextBPS && !from.Before(oldFrom) {
		return nil
	}
	if first := now.AddDate(0, 0, old.NoticeDays); from.Before(first) {
		return fmt.Errorf("the fee change to %d bps starts at %s, sooner than the published notice of %d days: fee_next_from must be %s or later",
			r.NextBPS, r.NextFrom, old.NoticeDays, first.UTC().Format(time.RFC3339))
	}
	return nil
}

// publishFee checks the config's fee against the published one and records it.
// A journal from before this record has none: its config is taken as published.
func (p *Pool) publishFee() error {
	r := feeRecord(&p.cfg)
	if p.fee != nil {
		if *p.fee == r {
			return nil
		}
		if err := checkFeeNotice(*p.fee, &p.cfg, p.now()); err != nil {
			return err
		}
	}
	if err := p.jr.Append(Event{Type: "fee", At: p.now().UTC(), Fee: &r}); err != nil {
		return err
	}
	p.fee = &r
	return nil
}
