// SPDX-License-Identifier: GPL-3.0-only
// Server-clock calibration for signing timestamps.
//
// Every signing path binds the local wall clock (ts/_rticket/x-khronos).
// A PC whose clock is minutes off gets empty-200 rejections on every
// route with no visible cause. The calibration measures the offset
// against the API host's Date header (the mechanism the WeBox Hongguo
// source uses, hongguo-compare REPORT §4.1) and signingNow applies it.
// The offset is clamped to ±10 minutes so a bogus Date header can never
// push signing further than that; calibration re-runs at most every
// 5 minutes (60 s after a failure) and is skipped when the round trip
// took over 10 s or the response was cached (Age != 0), either of
// which makes the Date header untrustworthy as "now".
package hongguo

import (
	"context"
	"net/http"
	"strconv"
	"sync"
	"time"
)

const (
	clockMaxOffset    = 10 * time.Minute
	clockRecalibrate  = 5 * time.Minute
	clockRetryAfter   = time.Minute
	clockMaxRoundTrip = 10 * time.Second
)

// Test-isolation switches for the 2026-12-11 batch enhancements:
// production defaults are all on; unit tests that assert exact
// request counts turn them off via isolatePlaybackSession.
var (
	clockProbeEnabled      = true
	jsonRegisterFallbackOn = true
	sdiExchangeEnabled     = true
	clockMu                sync.Mutex
	clockOffset            time.Duration
	clockCalibrated        bool
	clockNextTry           time.Time
)

// signingNow is the wall clock signing should use: local time plus the
// measured server offset (zero until a calibration succeeds).
func signingNow() time.Time {
	clockMu.Lock()
	defer clockMu.Unlock()
	return time.Now().Add(clockOffset)
}

// serverClockOffset reports the current calibration for diagnostics/tests.
func serverClockOffset() (time.Duration, bool) {
	clockMu.Lock()
	defer clockMu.Unlock()
	return clockOffset, clockCalibrated
}

// observeServerClock folds one response's Date header into the offset.
// start/end bracket the request; the server's second-resolution Date is
// taken as the midpoint of that second at the round-trip midpoint.
func observeServerClock(dateHeader, ageHeader string, start, end time.Time) bool {
	if end.Before(start) || end.Sub(start) > clockMaxRoundTrip {
		return false
	}
	if age, err := strconv.Atoi(ageHeader); ageHeader != "" && (err != nil || age != 0) {
		return false
	}
	date, err := http.ParseTime(dateHeader)
	if err != nil {
		return false
	}
	mid := start.Add(end.Sub(start) / 2)
	offset := date.Add(500 * time.Millisecond).Sub(mid)
	if offset > clockMaxOffset {
		offset = clockMaxOffset
	} else if offset < -clockMaxOffset {
		offset = -clockMaxOffset
	}
	clockMu.Lock()
	clockOffset = offset
	clockCalibrated = true
	clockNextTry = end.Add(clockRecalibrate)
	clockMu.Unlock()
	return true
}

// calibrateServerClock refreshes the offset if due. It is best-effort:
// any failure leaves the previous offset (or zero) in place and never
// blocks signing beyond one bounded GET.
func calibrateServerClock(ctx context.Context) {
	if !clockProbeEnabled {
		return
	}
	clockMu.Lock()
	due := !time.Now().Before(clockNextTry)
	if due {
		// Claim the slot before releasing the lock so concurrent
		// signers do not stampede the probe.
		clockNextTry = time.Now().Add(clockRetryAfter)
	}
	clockMu.Unlock()
	if !due {
		return
	}
	probeCtx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(probeCtx, http.MethodGet, activeProfile().raw.Playback.AppAPIBase+"/", nil)
	if err != nil {
		return
	}
	req.Header.Set("User-Agent", activeProfile().raw.Playback.VideoUA)
	req.Header.Set("Cache-Control", "no-cache")
	start := time.Now()
	res, err := httpClient.Do(req)
	end := time.Now()
	if err != nil {
		return
	}
	defer res.Body.Close()
	if res.StatusCode >= 500 {
		return
	}
	observeServerClock(res.Header.Get("Date"), res.Header.Get("Age"), start, end)
}
