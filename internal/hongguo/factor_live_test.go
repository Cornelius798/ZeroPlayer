package hongguo

import (
	"context"
	"net/http"
	"os"
	"strings"
	"testing"
	"time"
)

// Live regression for the factor backup path (2026-12-11): force the
// factor proof route end-to-end (fresh device, signedFactorVideoModel-
// Request, fullMobileJSONRoute) and require a real stream model back.
// Also exercises tryFactorPlaybackRoute, the exact last-resort entry
// signedJSON falls through to when every F13 route returns empty.
func TestLiveFactorBackupRoute(t *testing.T) {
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

	// Direct builder path, recording the selector actually used.
	dev, err := newDevice(ctx)
	if err != nil {
		t.Fatalf("device: %v", err)
	}
	req, selector, err := signedFactorVideoModelRequest(ctx, vid, dev, time.Now())
	if err != nil {
		t.Fatalf("build factor request: %v", err)
	}
	body, err := fullMobileJSONRoute(req, "factor")
	ok := err == nil && strings.Contains(string(body), "main_url")
	t.Logf("factor direct selector=%d ok=%v bodyLen=%d err=%v", selector, ok, len(body), err)
	if !ok {
		t.Fatalf("factor direct request did not return a stream (selector %d)", selector)
	}
	if model, err := parseVideoModel(body, vid); err != nil || len(model.rows()) == 0 {
		t.Fatalf("factor body did not parse to stream rows: err=%v", err)
	} else {
		t.Logf("factor direct rows=%d modelVID=%s", len(model.rows()), model.VideoID)
	}

	// The production last-resort entry point itself.
	resetRouteHealth()
	body, err = tryFactorPlaybackRoute(ctx, vid)
	ok = err == nil && strings.Contains(string(body), "main_url")
	t.Logf("factor last-resort ok=%v bodyLen=%d err=%v", ok, len(body), err)
	if !ok {
		t.Fatal("tryFactorPlaybackRoute did not return a stream")
	}
}
