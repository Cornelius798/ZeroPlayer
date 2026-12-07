package hongguo

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"testing"
)

// Every playback route answers an empty 200: the error must name the
// routes tried, with status, body length, logid and timing — and must
// still unwrap to errEmpty so the fallback and protocol-refresh checks
// keep working.
func TestPlaybackGatewayDiagnosticsOnEmpty(t *testing.T) {
	isolatePlaybackSession(t)
	oldClient := httpClient
	t.Cleanup(func() { httpClient = oldClient })
	httpClient = &http.Client{Transport: signingTransport(func(req *http.Request) (*http.Response, error) {
		if req.URL.Path == "/service/2/device_register/" {
			return jsonResponse(`{"device_id_str":"1234567890123456789","install_id_str":"2345678901234567890"}`), nil
		}
		res := jsonResponse("")
		res.Header.Set("X-Tt-Logid", "test-logid-1")
		res.Header.Set("Server-Timing", "total;dur=12")
		return res, nil
	})}
	_, err := ResolvePlay(context.Background(), "123", 0)
	if err == nil {
		t.Fatal("expected an empty-response error")
	}
	if !errors.Is(err, errEmpty) {
		t.Fatalf("error must still unwrap to errEmpty: %v", err)
	}
	msg := err.Error()
	for _, want := range []string{
		"取源失败", "接口返回空响应",
		"v5_post", "v5_tab", "v5_full",
		"http=200", "len=0",
		"logid=test-logid-1", "timing=total;dur=12",
	} {
		if !strings.Contains(msg, want) {
			t.Errorf("error missing %q: %s", want, msg)
		}
	}
}

func TestPlaybackAttemptString(t *testing.T) {
	a := PlaybackAttempt{Route: "v5_post", Path: "/novel/player/multi_video_model/preload/v1", HTTPStatus: 200, BodyLen: 0, LogID: "abc", ServerTiming: "total;dur=3"}
	want := "v5_post(/novel/player/multi_video_model/preload/v1, http=200, len=0, logid=abc, timing=total;dur=3)"
	if a.String() != want {
		t.Fatalf("got %q, want %q", a.String(), want)
	}
	b := PlaybackAttempt{Route: "legacy", Path: "/novel/player/multi_video_model/v1/", HTTPStatus: 200, BodyLen: 0}
	if b.String() != "legacy(/novel/player/multi_video_model/v1/, http=200, len=0)" {
		t.Fatalf("empty logid/timing must be omitted: %q", b.String())
	}
	// A gateway error with no attempts degrades to the bare message.
	if (&gatewayError{}).Error() != errEmpty.Error() {
		t.Fatalf("empty gateway error = %q", (&gatewayError{}).Error())
	}
}
