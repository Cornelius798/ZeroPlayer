// Structured gateway diagnostics for playback.
//
// An empty HTTP 200 used to surface as a bare "接口返回空响应" with no
// clue which route failed or why. Every playback HTTP call now records one
// PlaybackAttempt (route, path, status, body length, and the gateway's
// x-tt-logid / Server-Timing when present — the same fields MyDouyin's
// PlaybackAttempt carries), and a failed ResolvePlay returns them attached
// to the error. Diagnostics only: no signing or route-selection behaviour
// changes here.
package hongguo

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"sync"
)

// PlaybackAttempt records one gateway response during a playback attempt.
type PlaybackAttempt struct {
	Route        string
	Path         string // URL path only, never the query (device ids, ticket)
	HTTPStatus   int
	BodyLen      int
	LogID        string
	ServerTiming string
}

// String renders one attempt the way MyDouyin does: route, path, status,
// body length, then logid / timing when the gateway sent them.
func (a PlaybackAttempt) String() string {
	s := fmt.Sprintf("%s(%s, http=%d, len=%d", a.Route, a.Path, a.HTTPStatus, a.BodyLen)
	if a.LogID != "" {
		s += ", logid=" + a.LogID
	}
	if a.ServerTiming != "" {
		s += ", timing=" + a.ServerTiming
	}
	return s + ")"
}

// gatewayError is errEmpty with the recorded attempts attached. It unwraps
// to errEmpty, so every errors.Is(err, errEmpty) check in the codebase
// (fallback trigger, protocol auto-refresh) keeps working.
type gatewayError struct {
	attempts []PlaybackAttempt
}

func (e *gatewayError) Error() string {
	if len(e.attempts) == 0 {
		return errEmpty.Error()
	}
	parts := make([]string, len(e.attempts))
	for i, a := range e.attempts {
		parts[i] = a.String()
	}
	return "接口返回空响应（" + strings.Join(parts, "; ") + "）"
}

func (e *gatewayError) Unwrap() error { return errEmpty }

// LastLogID returns the most recent non-empty logid, for pasting into a
// report to whoever runs the gateway.
func (e *gatewayError) LastLogID() string {
	for i := len(e.attempts) - 1; i >= 0; i-- {
		if id := strings.TrimSpace(e.attempts[i].LogID); id != "" {
			return id
		}
	}
	return ""
}

type attemptRecorder struct {
	mu       sync.Mutex
	attempts []PlaybackAttempt
}

func (r *attemptRecorder) record(a PlaybackAttempt) {
	r.mu.Lock()
	r.attempts = append(r.attempts, a)
	r.mu.Unlock()
}

func (r *attemptRecorder) list() []PlaybackAttempt {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]PlaybackAttempt(nil), r.attempts...)
}

type attemptRecorderKey struct{}

// withAttemptRecorder attaches a fresh recorder to ctx; playback HTTP
// calls made with that ctx record their attempts into it.
func withAttemptRecorder(ctx context.Context) (context.Context, *attemptRecorder) {
	rec := &attemptRecorder{}
	return context.WithValue(ctx, attemptRecorderKey{}, rec), rec
}

func recorderFrom(ctx context.Context) *attemptRecorder {
	if ctx == nil {
		return nil
	}
	rec, _ := ctx.Value(attemptRecorderKey{}).(*attemptRecorder)
	return rec
}

// recordPlaybackAttempt stores one attempt from a playback HTTP call.
// It is a no-op when no recorder is attached to ctx (non-playback calls)
// or when route is empty.
func recordPlaybackAttempt(ctx context.Context, route string, req *http.Request, res *http.Response, bodyLen int) {
	if route == "" || req == nil {
		return
	}
	rec := recorderFrom(ctx)
	if rec == nil {
		return
	}
	a := PlaybackAttempt{Route: route, BodyLen: bodyLen}
	if req.URL != nil {
		a.Path = req.URL.Path
	}
	if res != nil {
		a.HTTPStatus = res.StatusCode
		a.LogID = strings.TrimSpace(res.Header.Get("X-Tt-Logid"))
		a.ServerTiming = strings.TrimSpace(res.Header.Get("Server-Timing"))
	}
	rec.record(a)
}

// withPlaybackDiagnostics attaches the recorded attempts to an errEmpty
// error; any other error (or no attempts) passes through unchanged.
func withPlaybackDiagnostics(err error, rec *attemptRecorder) error {
	if err == nil || !errors.Is(err, errEmpty) || rec == nil {
		return err
	}
	attempts := rec.list()
	if len(attempts) == 0 {
		return err
	}
	return &gatewayError{attempts: attempts}
}

// doJSONRoute is doJSON for one named playback route: it performs the
// request and records the gateway's response (status, body length, logid,
// timing) into the recorder attached to req's context.
func doJSONRoute(req *http.Request, route string) ([]byte, error) {
	res, err := httpClient.Do(req)
	if err != nil {
		recordPlaybackAttempt(req.Context(), route, req, nil, 0)
		return nil, err
	}
	body, rerr := readJSONResponse(res)
	recordPlaybackAttempt(req.Context(), route, req, res, len(body))
	return body, rerr
}
