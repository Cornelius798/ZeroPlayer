package hongguo

import (
	"context"
	"net/http"
	"os"
	"strings"
	"testing"
	"time"
)

// Live regression for the 2026-12-11 batch merge: JSON registration
// fallback, server-clock calibration, search cursor pagination and
// the SDI token chain, each exercised against the real service.
func TestLiveBatchMerge(t *testing.T) {
	if os.Getenv("SMOVIE_LIVE") == "" {
		t.Skip("set SMOVIE_LIVE=1")
	}
	if os.Getenv("SMOVIE_USE_ENV_PROXY") == "1" {
		oldHTTP, oldSite, oldMedia := httpClient, siteClient, mediaClient
		proxyClient := &http.Client{Transport: &http.Transport{Proxy: http.ProxyFromEnvironment}}
		httpClient, siteClient, mediaClient = proxyClient, proxyClient, proxyClient
		defer func() { httpClient, siteClient, mediaClient = oldHTTP, oldSite, oldMedia }()
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()
	const vid = "7701937936731737112"
	pb := activeProfile().raw.Playback

	// 1. Clock calibration against the real API host.
	clockMu.Lock()
	clockNextTry = time.Time{}
	clockMu.Unlock()
	calibrateServerClock(ctx)
	off, calibrated := serverClockOffset()
	t.Logf("clock calibrated=%v offset=%v", calibrated, off)
	if !calibrated {
		t.Fatal("clock calibration failed")
	}

	// 2. JSON registration alone, then a real stream with that identity.
	jsonDev, err := registerDeviceJSON(ctx)
	if err != nil {
		t.Fatalf("json registration: %v", err)
	}
	t.Logf("json registration ok device=%s… iid=%s…", jsonDev.DeviceID[:4], jsonDev.IID[:4])
	api := primaryMobileVideoAPI(pb)
	req, err := signedRequest(ctx, api, mobileVideoPayloadForAPI(vid, api), jsonDev, signingNow())
	if err != nil {
		t.Fatalf("build request with json identity: %v", err)
	}
	body, err := doJSON(req)
	if err != nil || !strings.Contains(string(body), "main_url") {
		t.Fatalf("stream with json identity: err=%v bodyLen=%d", err, len(body))
	}
	t.Logf("stream with json identity ok bodyLen=%d", len(body))

	// 3. SDI exchange on a normally registered device, refresh path,
	// then a mobile-route stream carrying the real token in field 16.
	dev, err := registerDeviceTTData(ctx)
	if err != nil {
		t.Fatalf("ttdata registration: %v", err)
	}
	tok, err := sdiExchange(ctx, dev, "")
	if err != nil {
		t.Fatalf("sdi exchange: %v", err)
	}
	t.Logf("sdi exchange ok status=%d tokenLen=%d", tok.Status, len(tok.Value))
	if tok.Status == 202 {
		refreshed, err := sdiExchange(ctx, dev, tok.Value)
		if err != nil {
			t.Fatalf("sdi refresh: %v", err)
		}
		t.Logf("sdi refresh ok status=%d tokenLen=%d", refreshed.Status, len(refreshed.Value))
		tok = refreshed
	}
	dev.sdiToken = tok.Value
	req, err = signedMobileTabRequest(ctx, vid, dev, signingNow())
	if err != nil {
		t.Fatalf("build tab request with sdi token: %v", err)
	}
	body, err = doJSON(req)
	if err != nil || !strings.Contains(string(body), "main_url") {
		t.Fatalf("stream with sdi token: err=%v bodyLen=%d", err, len(body))
	}
	t.Logf("stream with sdi token ok bodyLen=%d", len(body))

	// 4. Search cursor pagination: pages 1-3 pairwise disjoint.
	seen := map[string]int{}
	for page := 1; page <= 3; page++ {
		p, err := SearchViaApp(ctx, "逆袭", page)
		if err != nil {
			t.Fatalf("search page %d: %v", page, err)
		}
		dup := 0
		for _, item := range p.Items {
			if prev, ok := seen[item.ID]; ok && prev != page {
				dup++
			}
			seen[item.ID] = page
		}
		t.Logf("search page %d items=%d crossPageDup=%d totalPages=%d", page, len(p.Items), dup, p.TotalPages)
		if len(p.Items) == 0 {
			t.Fatalf("search page %d empty", page)
		}
		if dup > 0 {
			t.Fatalf("search page %d repeats %d items from earlier pages", page, dup)
		}
	}
}
