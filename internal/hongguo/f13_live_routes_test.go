package hongguo

import (
	"bytes"
	"context"
	"crypto/md5"
	"io"
	"net/http"
	"os"
	"strconv"
	"strings"
	"testing"
	"time"
)

// Live regression for the F13 full-selector merge (2026-12-11): each of
// the six playback routes must return a stream with its natural
// selector (no _rticket search on V5), and table-family selectors
// (1/4/7/10/13) must be observed succeeding live.
func TestLiveF13FullRoutes(t *testing.T) {
	if os.Getenv("SMOVIE_LIVE") == "" {
		t.Skip("set SMOVIE_LIVE=1")
	}
	if os.Getenv("SMOVIE_USE_ENV_PROXY") == "1" {
		oldHTTP, oldSite, oldMedia := httpClient, siteClient, mediaClient
		proxyClient := &http.Client{Transport: &http.Transport{Proxy: http.ProxyFromEnvironment}}
		httpClient, siteClient, mediaClient = proxyClient, proxyClient, proxyClient
		defer func() { httpClient, siteClient, mediaClient = oldHTTP, oldSite, oldMedia }()
	}
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
	defer cancel()

	const vid = "7701937936731737112"
	dev, err := newDevice(ctx)
	if err != nil {
		t.Fatalf("device: %v", err)
	}
	pb := activeProfile().raw.Playback

	selectorOf := func(req *http.Request) uint32 {
		var body []byte
		if req.GetBody != nil {
			rc, err := req.GetBody()
			if err == nil {
				body, _ = io.ReadAll(rc)
				_ = rc.Close()
			}
		}
		bh := md5.Sum(body)
		q := req.URL.Query()
		ts64, _ := strconv.ParseUint(q.Get("ts"), 10, 32)
		if ts64 == 0 {
			ts64 = uint64(time.Now().Unix())
		}
		return f13RawNibble(sm3([]byte(req.URL.RawQuery)), bh[:], uint32(ts64))
	}
	check := func(route string, req *http.Request, body []byte, err error) bool {
		sel := selectorOf(req)
		ok := err == nil && len(bytes.TrimSpace(body)) > 0 && strings.Contains(string(body), "main_url")
		t.Logf("route=%s selector=%d ok=%v bodyLen=%d err=%v", route, sel, ok, len(body), err)
		return ok
	}

	routes := []struct {
		name  string
		build func() (*http.Request, error)
		full  bool
	}{
		{"v5_post", func() (*http.Request, error) {
			api := primaryMobileVideoAPI(pb)
			return signedRequest(ctx, api, mobileVideoPayloadForAPI(vid, api), dev, time.Now())
		}, false},
		{"v5_tab", func() (*http.Request, error) {
			return signedMobileTabRequest(ctx, vid, dev, time.Now())
		}, false},
		{"v5_full", func() (*http.Request, error) {
			return signedFullMobileRequest(ctx, mobileVideoPayload(vid), dev, time.Now())
		}, true},
		{"v5_player", func() (*http.Request, error) {
			return signedMobileRequestURL(ctx, mobileVideoAPI, mobileVideoPayloadForAPI(vid, mobileVideoAPI), dev, time.Now())
		}, false},
		{"v5", func() (*http.Request, error) {
			api := pb.AppAPIBase + "/novel/player/multi_video_model/v1/"
			return signedMobileRequestURL(ctx, api, mobileVideoPayloadForAPI(vid, api), dev, time.Now())
		}, false},
		{"legacy", func() (*http.Request, error) {
			return signedRequest(ctx, pb.AppAPIBase+"/novel/player/multi_video_model/v1/", mobileVideoPayload(vid), dev, time.Now())
		}, false},
	}
	tableOK := false
	for _, r := range routes {
		req, err := r.build()
		if err != nil {
			t.Errorf("%s build: %v", r.name, err)
			continue
		}
		var body []byte
		if r.full {
			body, err = fullMobileJSONRoute(req, r.name)
		} else {
			body, err = doJSONRoute(req, r.name)
		}
		sel := selectorOf(req)
		if check(r.name, req, body, err) && sel%3 == 1 {
			tableOK = true
		} else if err != nil || !strings.Contains(string(body), "main_url") {
			t.Errorf("%s did not return a stream", r.name)
		}
	}

	// Keep trying v5_post with natural tickets until a table-family
	// selector (1/4/7/10/13) is observed succeeding live.
	for attempt := 0; !tableOK && attempt < 40; attempt++ {
		time.Sleep(3 * time.Millisecond)
		api := primaryMobileVideoAPI(pb)
		req, err := signedRequest(ctx, api, mobileVideoPayloadForAPI(vid, api), dev, time.Now())
		if err != nil {
			t.Fatalf("v5_post rebuild: %v", err)
		}
		sel := selectorOf(req)
		body, err := doJSONRoute(req, "v5_post")
		ok := err == nil && strings.Contains(string(body), "main_url")
		t.Logf("table-hunt attempt=%d selector=%d ok=%v bodyLen=%d err=%v", attempt, sel, ok, len(body), err)
		if ok && sel%3 == 1 {
			tableOK = true
		}
		if !ok {
			t.Fatalf("v5_post natural selector %d failed live", sel)
		}
	}
	if !tableOK {
		t.Fatal("no table-family selector observed succeeding live")
	}
}
