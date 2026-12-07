package hongguo

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestRemoteSignerConfigAndHeaderReplacement(t *testing.T) {
	isolatePlaybackSession(t)
	if err := SetSignerConfig("http://signer.example.com", ""); err == nil {
		t.Fatal("non-loopback HTTP signer URL should be rejected")
	}
	if err := SetSignerConfig("https://signer.example.com", "tok"); err != nil {
		t.Fatalf("HTTPS signer URL rejected: %v", err)
	}

	var gotToken, gotURL string
	signerSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/feature-hash" {
			http.NotFound(w, r)
			return
		}
		gotToken = r.Header.Get("X-Signer-Token")
		var in map[string]string
		_ = json.NewDecoder(r.Body).Decode(&in)
		gotURL = in["url"]
		_, _ = w.Write([]byte(`{"headers":{"X-Medusa":"remote-medusa","X-Gorgon":"remote-gorgon","X-Khronos":"1800000000","X-Helios":"remote-helios"}}`))
	}))
	defer signerSrv.Close()

	oldClient := httpClient
	httpClient = signerSrv.Client()
	t.Cleanup(func() { httpClient = oldClient })

	if err := SetSignerConfig(signerSrv.URL, "secret-token"); err != nil {
		t.Fatalf("loopback HTTP signer URL rejected: %v", err)
	}
	dev := &device{DeviceID: "1234567890123456789", IID: "2345678901234567890", CDID: "synthetic"}
	req, err := signedFullMobileRequest(context.Background(), mobileVideoPayload("123"), dev, time.Unix(1800000000, 0))
	if err != nil {
		t.Fatalf("signedFullMobileRequest with remote signer failed: %v", err)
	}
	if gotToken != "secret-token" || !strings.Contains(gotURL, "/novel/player/multi_video_model/player/v1") {
		t.Fatalf("signer did not receive expected request: token=%q url=%q", gotToken, gotURL)
	}
	if req.Header.Get("x-medusa") != "remote-medusa" || req.Header.Get("x-gorgon") != "remote-gorgon" {
		t.Fatalf("headers not replaced by remote signer: medusa=%q gorgon=%q", req.Header.Get("x-medusa"), req.Header.Get("x-gorgon"))
	}
}
