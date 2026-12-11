package hongguo

import (
	"net/http"
	"testing"
	"time"
)

func resetClock(t *testing.T) {
	t.Helper()
	clockMu.Lock()
	oldOffset, oldCal, oldNext := clockOffset, clockCalibrated, clockNextTry
	clockOffset, clockCalibrated, clockNextTry = 0, false, time.Time{}
	clockMu.Unlock()
	t.Cleanup(func() {
		clockMu.Lock()
		clockOffset, clockCalibrated, clockNextTry = oldOffset, oldCal, oldNext
		clockMu.Unlock()
	})
}

func TestObserveServerClock(t *testing.T) {
	resetClock(t)
	start := time.Date(2026, 12, 11, 18, 0, 0, 0, time.UTC)
	end := start.Add(200 * time.Millisecond)
	// Server says 18:02:00 while local midpoint is 18:00:00.1: the
	// offset is +119.9s (Date taken at its second's midpoint).
	if !observeServerClock("Fri, 11 Dec 2026 18:02:00 GMT", "", start, end) {
		t.Fatal("calibration rejected")
	}
	off, ok := serverClockOffset()
	if !ok || off < 119*time.Second || off > 121*time.Second {
		t.Fatalf("offset = %v ok=%v", off, ok)
	}
	if got := signingNow().Sub(time.Now()); got < 118*time.Second || got > 122*time.Second {
		t.Fatalf("signingNow skew = %v", got)
	}
}

func TestObserveServerClockRejects(t *testing.T) {
	resetClock(t)
	start := time.Date(2026, 12, 11, 18, 0, 0, 0, time.UTC)
	cases := []struct {
		name       string
		date, age  string
		start, end time.Time
	}{
		{"cached", "Fri, 11 Dec 2026 18:00:00 GMT", "30", start, start.Add(time.Second)},
		{"slow", "Fri, 11 Dec 2026 18:00:00 GMT", "", start, start.Add(11 * time.Second)},
		{"garbage date", "not a date", "", start, start.Add(time.Second)},
		{"backwards", "Fri, 11 Dec 2026 18:00:00 GMT", "", start.Add(time.Second), start},
	}
	for _, c := range cases {
		if observeServerClock(c.date, c.age, c.start, c.end) {
			t.Errorf("%s: accepted", c.name)
		}
	}
	if _, ok := serverClockOffset(); ok {
		t.Fatal("rejected observations calibrated the clock")
	}
}

func TestObserveServerClockClamps(t *testing.T) {
	resetClock(t)
	start := time.Date(2026, 12, 11, 18, 0, 0, 0, time.UTC)
	// Server an hour ahead: clamp to +10m rather than trusting it fully.
	if !observeServerClock("Fri, 11 Dec 2026 19:00:00 GMT", "", start, start.Add(100*time.Millisecond)) {
		t.Fatal("calibration rejected")
	}
	if off, _ := serverClockOffset(); off != clockMaxOffset {
		t.Fatalf("offset = %v, want clamp %v", off, clockMaxOffset)
	}
	// And the Date format round-trips through http.ParseTime.
	if _, err := http.ParseTime(start.Format(http.TimeFormat)); err != nil {
		t.Fatal(err)
	}
}
