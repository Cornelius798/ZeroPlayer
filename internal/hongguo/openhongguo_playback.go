// Playback-only openhongguo SDK backup (restored in v1.0.7).
//
// v1.0.6 removed the whole openhongguo SDK dependency. That exposed a
// regression: for content whose built-in V5 routes return an empty response,
// the SDK's ResolvePlayback backup was the path that delivered playback in
// v1.0.5 (its V5 uses field-21 369 and it falls back to the legacy 551
// playback endpoint). With the backup gone, such episodes fail with
// "取源失败：接口返回空响应" and no working route remains.
//
// This file restores ONLY the playback backup. Seasons, episodes,
// recommendations, HotSearch/Suggest stay on smovie's own implementations
// (internal/hongguo/discovery.go, catalog.go); DRM ContentKey stays on the
// vendored internal/drm/spade.go; the remote signer stays in
// internal/hongguo/remote_signer.go. The SDK is therefore only a playback
// fallback again, as it was in v1.0.5.
//
// Ported from beilunyang/openhongguo v0.4.1 (Apache License 2.0) via the
// pre-v1.0.6 adapter; the SDK client construction and stream selection are
// unchanged from v1.0.5. The profile OpenhongguoAPIOrigin/RegisterOrigin
// override is omitted (those fields were always empty in practice, so the
// SDK defaults apply, exactly as in v1.0.5).
package hongguo

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"

	"github.com/beilunyang/openhongguo/adapters/filestore"
	"github.com/beilunyang/openhongguo/adapters/memstore"
	"github.com/beilunyang/openhongguo/sdk"
	"github.com/beilunyang/openhongguo/sdk/model"
)

var (
	ohgMu          sync.Mutex
	ohgClient      *sdk.Client
	ohgProfilePath string
	// ohgBackupEnabled allows unit tests that assert exact built-in retry counts
	// to isolate the built-in pipeline without disabling production fallback.
	ohgBackupEnabled = true
	// ohgTransportOverride lets tests inject a mock sdk.Transport.
	ohgTransportOverride sdk.Transport
)

// SetOpenhongguoProfileFile sets where openhongguo persists its anonymous
// device profile JSON. Empty uses in-memory storage.
func SetOpenhongguoProfileFile(path string) {
	ohgMu.Lock()
	defer ohgMu.Unlock()
	if ohgProfilePath != path {
		ohgProfilePath = path
		ohgClient = nil
	}
}

func resetOpenhongguoClient() {
	ohgMu.Lock()
	ohgClient = nil
	ohgMu.Unlock()
}

// directSDKTransport adapts smovie's directTransport httpClient to sdk.Transport,
// keeping VPN bypass and enforcing anonymous-only header boundaries.
type directSDKTransport struct {
	client *http.Client
}

func (t *directSDKTransport) Do(ctx context.Context, req *sdk.Request) (*sdk.Response, error) {
	if req == nil {
		return nil, errors.New("openhongguo transport: nil request")
	}
	for name, value := range req.Headers {
		if strings.EqualFold(name, "Authorization") || (strings.EqualFold(name, "Cookie") && !ohgGuestCookieAllowed(value)) {
			return nil, fmt.Errorf("%w: credential header refused", sdk.ErrAuthenticationRequired)
		}
	}
	method := req.Method
	if method == "" {
		method = http.MethodGet
	}
	hreq, err := http.NewRequestWithContext(ctx, method, req.URL, bytes.NewReader(req.Body))
	if err != nil {
		return nil, err
	}
	for k, v := range req.Headers {
		hreq.Header.Set(k, v)
	}
	client := t.client
	if client == nil {
		client = httpClient
	}
	resp, err := client.Do(hreq)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 8<<20))
	if err != nil {
		return nil, err
	}
	headers := map[string]string{}
	for k, values := range resp.Header {
		if strings.EqualFold(k, "Set-Cookie") || strings.EqualFold(k, "Cookie") {
			continue
		}
		if len(values) > 0 {
			headers[k] = values[0]
		}
	}
	cookies := map[string]string{}
	for _, cookie := range resp.Cookies() {
		if cookie.Name != "" {
			cookies[cookie.Name] = cookie.Value
		}
	}
	return &sdk.Response{
		StatusCode: resp.StatusCode,
		Headers:    headers,
		Body:       body,
		Cookies:    cookies,
	}, nil
}

func ohgGuestCookieAllowed(value string) bool {
	lower := strings.ToLower(value)
	if strings.Contains(lower, "session") || strings.Contains(lower, "odin_tt") {
		return false
	}
	return strings.Contains(value, "passport_csrf_token=;") &&
		strings.Contains(value, "install_id=") &&
		strings.Contains(value, "ttreq=")
}

func getOpenhongguoClient() (*sdk.Client, error) {
	ohgMu.Lock()
	defer ohgMu.Unlock()
	if ohgClient != nil {
		return ohgClient, nil
	}
	var store sdk.ProfileStore
	if ohgProfilePath != "" {
		store = filestore.New(ohgProfilePath)
	} else {
		store = memstore.New()
	}
	transport := ohgTransportOverride
	if transport == nil {
		transport = &directSDKTransport{}
	}
	cfg := CurrentSignerConfig()
	opts := sdk.Options{
		Transport:     transport,
		ProfileStore:  store,
		RetryAttempts: 2,
		DeviceResets:  sdk.Int(1),
		SignerURL:     cfg.URL,
		SignerToken:   cfg.Token,
	}
	c, err := sdk.NewClient(opts)
	if err != nil {
		return nil, err
	}
	ohgClient = c
	return c, nil
}

func resolvePlayViaOpenhongguo(ctx context.Context, vid string, maxPx int) (*PlayInfo, error) {
	c, err := getOpenhongguoClient()
	if err != nil {
		return nil, err
	}
	pb, err := c.ResolvePlayback(ctx, vid, sdk.PlaybackOptions{})
	if err != nil && !errors.Is(err, sdk.ErrDRMProtected) {
		return nil, err
	}
	if pb == nil || len(pb.Streams) == 0 {
		return nil, errors.New("openhongguo 未返回可用片源")
	}
	contentKey := ""
	if pb.Protected {
		k, keyErr := sdk.ContentKey(pb)
		if keyErr != nil {
			return nil, fmt.Errorf("解密密钥派生失败：%w", keyErr)
		}
		contentKey = k.Hex
	}
	return selectOpenhongguoStream(vid, pb, contentKey, maxPx)
}

var digitsPattern = regexp.MustCompile(`\d+`)

func selectOpenhongguoStream(vid string, pb *model.Playback, contentKey string, maxPx int) (*PlayInfo, error) {
	type cand struct {
		stream model.Stream
		codec  string
		rank   int
		pixels int
		w, h   int
	}
	var cands []cand
	for _, s := range pb.Streams {
		if s.HLS {
			continue
		}
		codec, rank := compatibleCodecString(s.Codec)
		if rank == 2 {
			continue
		}
		w, h := s.Width, s.Height
		px := min(w, h)
		if px == 0 {
			px, _ = strconv.Atoi(digitsPattern.FindString(firstNonEmpty(s.Definition, s.Quality)))
		}
		cands = append(cands, cand{stream: s, codec: codec, rank: rank, pixels: px, w: w, h: h})
	}
	if len(cands) == 0 {
		return nil, errors.New("本集暂未提供兼容的 H.264/HEVC 片源")
	}
	sort.SliceStable(cands, func(i, j int) bool {
		if cands[i].pixels != cands[j].pixels {
			return cands[i].pixels > cands[j].pixels
		}
		if cands[i].rank != cands[j].rank {
			return cands[i].rank < cands[j].rank
		}
		return cands[i].stream.Bitrate > cands[j].stream.Bitrate
	})
	var qualities []int
	for _, c := range cands {
		if c.pixels > 0 && (len(qualities) == 0 || qualities[len(qualities)-1] != c.pixels) {
			qualities = append(qualities, c.pixels)
		}
	}
	if maxPx > 0 {
		var fit []cand
		for _, c := range cands {
			if c.pixels <= maxPx {
				fit = append(fit, c)
			}
		}
		if len(fit) == 0 {
			low := cands[len(cands)-1].pixels
			for _, c := range cands {
				if c.pixels == low {
					fit = append(fit, c)
				}
			}
		}
		cands = fit
	}
	audioURL := ""
	if rawAudio := cleanURL(pb.AudioURL); rawAudio != "" {
		if checkMediaURL(rawAudio) == nil {
			audioURL = rawAudio
		}
	}
	ua := activeProfile().raw.Playback.PlaybackUA
	var lastErr error
	for _, c := range cands {
		var urls []string
		seen := map[string]bool{}
		for _, raw := range []string{c.stream.URL, c.stream.BackupURL} {
			u := cleanURL(raw)
			if u == "" || seen[u] {
				continue
			}
			if err := checkMediaURL(u); err != nil {
				lastErr = err
				continue
			}
			seen[u] = true
			urls = append(urls, u)
		}
		if len(urls) == 0 {
			continue
		}
		codec := c.codec
		if codec == "bytevc1" {
			codec = "hevc"
		}
		quality := ""
		if c.pixels > 0 {
			quality = strconv.Itoa(c.pixels) + "P"
		}
		return &PlayInfo{
			VID:        vid,
			URL:        urls[0],
			BackupURLs: urls[1:],
			AudioURL:   audioURL,
			ContentKey: contentKey,
			Codec:      codec,
			Quality:    quality,
			UserAgent:  ua,
			Width:      c.w,
			Height:     c.h,
			Qualities:  qualities,
		}, nil
	}
	if lastErr == nil {
		lastErr = errors.New("本集片源地址无法解析")
	}
	return nil, lastErr
}

func compatibleCodecString(raw string) (string, int) {
	codec := strings.ToLower(strings.TrimSpace(raw))
	switch codec {
	case "h264", "avc", "avc1":
		return codec, 0
	case "hevc", "h265", "hvc1", "hev1", "bytevc1":
		return codec, 1
	default:
		return codec, 2
	}
}

func isOpenhongguoBackupEnabled() bool {
	ohgMu.Lock()
	defer ohgMu.Unlock()
	return ohgBackupEnabled
}
