package hongguo

import (
	"context"
	"net/http"
	"os"
	"testing"
	"time"
)

// Live regression for QR sign-in start (2026-12-12): the web passport
// issues a token + PNG and the first poll reports waiting ("new").
// Completing a login needs a human scan, so only the start is probed.
func TestLiveQRLoginStart(t *testing.T) {
	if os.Getenv("SMOVIE_LIVE") == "" {
		t.Skip("set SMOVIE_LIVE=1")
	}
	if os.Getenv("SMOVIE_USE_ENV_PROXY") == "1" {
		oldHTTP, oldSite, oldMedia := httpClient, siteClient, mediaClient
		proxyClient := &http.Client{Transport: &http.Transport{Proxy: http.ProxyFromEnvironment}}
		httpClient, siteClient, mediaClient = proxyClient, proxyClient, proxyClient
		defer func() { httpClient, siteClient, mediaClient = oldHTTP, oldSite, oldMedia }()
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	qr, err := StartQRLogin(ctx)
	if err != nil {
		t.Fatalf("start: %v", err)
	}
	if len(qr.Token) == 0 || len(qr.ImagePNG) < 100 {
		t.Fatalf("bad qr token=%d png=%d", len(qr.Token), len(qr.ImagePNG))
	}
	state, account, err := qr.Poll(ctx)
	if err != nil {
		t.Fatalf("poll: %v", err)
	}
	if state != QRWaiting || account != nil {
		t.Fatalf("state=%s account=%v, want waiting", state, account)
	}
	t.Logf("qr start ok tokenLen=%d pngLen=%d state=%s", len(qr.Token), len(qr.ImagePNG), state)
}
