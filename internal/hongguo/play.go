package hongguo

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/md5"
	"crypto/rand"
	"crypto/sha512"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"math"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"smovie/internal/drm"
)

const (
	registerURL = "https://log5-applog-lf.fqnovel.com/service/2/device_register/?tt_data=a&cronet_version=8d40f833_2026-03-03&ttnet_version=4.2.243.31-douyin&use_store_region_cookie=1"
	appAPIBase  = "https://api5-normal-sinfonlineb.fqnovel.com"
	videoAPI    = appAPIBase + "/novel/player/multi_video_model/v1/"
	tabVideoAPI = appAPIBase + "/reading/bookapi/video_tab/multi_video_model/v1/"
	videoUA     = "com.phoenix.read/71332 (Linux; U; Android 16; zh_CN; 25053RT47C; Build/BP2A.250605.031.A3; Cronet/TTNetVersion:04657795 2026-01-23 QuicVersion:c67e9834 2025-09-08)"
	playbackUA  = "com.phoenix.read/71532 (Linux; U; Android 9; SM-N9860; Build/PQ3A.190705.10241111;tt-ok/3.12.13.20)"
	registerUA  = "com.phoenix.read/72232 (Linux; U; Android 16; zh_CN; 25053RT47C; Build/BP2A.250605.031.A3)"
)

var kdfSalt, _ = hex.DecodeString("4dd4c2e6b83162090e52b3c7a6733ba41cb2462b829ab58a196b39db57177524f49baf7f08e8d68d26a72e37c1a95a2f1f05a51892aef2949732b62a38aadd58")

var deviceQuery = map[string]string{
	"ac": "wifi", "channel": "update_64", "aid": "8662", "app_name": "novelread",
	"version_code": "71332", "version_name": "7.1.3.32", "device_platform": "android", "os": "android",
	"ssmix": "a", "device_type": "25053RT47C", "device_brand": "Redmi", "language": "zh", "os_api": "36",
	"os_version": "16", "manifest_version_code": "71332", "resolution": "1280*2772", "dpi": "520",
	"update_version_code": "71332", "host_abi": "arm64-v8a", "dragon_device_type": "phone", "pv_player": "71332",
	"compliance_status": "0", "need_personal_recommend": "1", "player_so_load": "1", "is_android_pad_screen": "0",
}

// device is an anonymous identity. The playback profile can reuse a
// successful identity; other SDK profiles still receive fresh identities.
type device struct {
	DeviceID, IID, CDID string
	Cookie              string // anonymous registration cookies, kept in memory only
	sdiToken            string // exchanged SDI SDK token for field 16; empty = synthetic
	fullPlayback        bool   // successful full V5 wire profile; protected by playbackGate
	singleVideoModel    bool   // successful single video_model/v1 V5+551 profile; protected by playbackGate
}

var (
	deviceMu       sync.Mutex
	deviceRetry    time.Time
	deviceRetryErr error
	// The gate serializes playback API calls and protects playbackDevice.
	// Waiting callers can cancel without registering another device.
	playbackGate   = make(chan struct{}, 1)
	playbackDevice *device
)

func newDevice(ctx context.Context) (*device, error) {
	deviceMu.Lock()
	defer deviceMu.Unlock()
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if time.Now().Before(deviceRetry) {
		// Concurrent playback and prefetch may hit the cooldown first. Keep
		// the original cause so a timeout or HTTP rejection is not hidden.
		if deviceRetryErr != nil {
			return nil, deviceRetryErr
		}
		return nil, errors.New("匿名播放设备注册失败，请稍后重试")
	}
	registrationCtx, cancel := context.WithTimeout(ctx, 13*time.Second)
	defer cancel()
	d, err := registerDevice(registrationCtx)
	if err != nil {
		if ctx.Err() == nil {
			deviceRetry = time.Now().Add(10 * time.Second)
			var status *apiStatusError
			if errors.As(err, &status) && status.retryAt.After(deviceRetry) {
				deviceRetry = status.retryAt
			}
			deviceRetryErr = err
		}
		return nil, err
	}
	deviceRetry = time.Time{}
	deviceRetryErr = nil
	// Best-effort SDI token exchange; failure keeps the synthetic
	// field-16 token and never blocks playback.
	sdiCtx, sdiCancel := context.WithTimeout(ctx, 6*time.Second)
	ensureSDIToken(sdiCtx, d)
	sdiCancel()
	return d, nil
}

func randomUUID() string {
	b := make([]byte, 16)
	_, _ = rand.Read(b)
	b[6] = b[6]&0x0f | 0x40
	b[8] = b[8]&0x3f | 0x80
	h := hex.EncodeToString(b)
	return h[0:8] + "-" + h[8:12] + "-" + h[12:16] + "-" + h[16:20] + "-" + h[20:]
}

func randomHex(n int) string {
	b := make([]byte, n)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

func registerDeviceTTData(ctx context.Context) (*device, error) {
	prof := activeProfile().raw.Playback
	reg := prof.Register
	now := signingNow().UnixMilli()
	cdid := randomUUID()
	header := map[string]any{
		"display_name": "红果免费短剧", "update_version_code": reg.VersionCode, "manifest_version_code": reg.VersionCode,
		"app_version_minor": reg.AppVersion, "aid": 8662, "channel": "update_64", "package": "com.phoenix.read",
		"app_version": reg.AppVersion, "version_code": reg.VersionCode, "sdk_version": reg.SDKVersion,
		"sdk_target_version": 29, "git_hash": "3a88f4e", "os": "Android", "os_version": "16", "os_api": 36,
		"device_model": reg.DeviceModel, "device_brand": reg.DeviceBrand, "device_manufacturer": reg.DeviceBrand,
		"cpu_abi": "arm64-v8a", "release_build": "b5e187f", "density_dpi": 520, "display_density": "mdpi",
		"resolution": "1280x2772", "language": "zh", "timezone": 8, "access": "wifi", "not_request_sender": 0,
		"carrier": "CHINA MOBILE", "mcc_mnc": "46000", "rom": "eng.root.20231116.160340",
		"rom_version": "W528JS release-keys", "cdid": cdid,
		"sig_hash": reg.SigHash, "openudid": randomHex(8),
		"clientudid": randomUUID(), "ipv6_list": []any{}, "region": "CN", "tz_name": "Asia/Shanghai",
		"tz_offset": 28800, "sim_region": "cn", "sim_serial_number": []any{}, "oaid_may_support": false,
		"req_id": randomUUID(), "device_platform": "android",
		"custom":                map[string]any{"account_region_src": "fallback", "account_region": "cn", "host_bit": 64, "dragon_device_type": "phone"},
		"pre_installed_channel": "", "apk_first_install_time": now, "is_system_app": 0, "sdk_flavor": "china", "guest_mode": 0,
	}
	payload, _ := json.Marshal(map[string]any{"magic_tag": "ss_app_log", "header": header, "_gen_time": now})
	var gz bytes.Buffer
	zw := gzip.NewWriter(&gz)
	_, _ = zw.Write(payload)
	_ = zw.Close()
	compressed := gz.Bytes()

	random := make([]byte, 32)
	_, _ = rand.Read(random)
	h1 := sha512.Sum512(random)
	derived := sha512.Sum512(append(h1[:], kdfSalt...))
	block, _ := aes.NewCipher(derived[:16])
	digest := sha512.Sum512(compressed)
	plain := pkcs7(append(digest[:], compressed...))
	enc := make([]byte, len(plain))
	cipher.NewCBCEncrypter(block, derived[16:32]).CryptBlocks(enc, plain)
	prefix, _ := hex.DecodeString("746305100000")
	data := append(append(prefix, random...), enc...)

	stub := md5.Sum(data)
	req, _ := http.NewRequestWithContext(ctx, http.MethodPost, prof.RegisterURL, bytes.NewReader(data))
	for k, v := range map[string]string{
		"User-Agent": prof.RegisterUA, "Accept": "application/json", "Content-Type": "application/octet-stream;tt-data=a",
		"log-encode-type": "gzip", "x-ss-dp": "8662", "x-ss-req-ticket": strconv.FormatInt(now, 10),
		"x-vc-bdturing-sdk-version": "4.0.3.cn", "lc": "101", "sdk-version": "2",
		"passport-sdk-version": "5051452", "x-neptune": "-8|50:51:59:30:40:47:49:39",
		"x-ss-stub": strings.ToUpper(hex.EncodeToString(stub[:])),
	} {
		req.Header.Set(k, v)
	}
	start := time.Now()
	res, err := httpClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("匿名播放设备注册失败：%w", err)
	}
	observeServerClock(res.Header.Get("Date"), res.Header.Get("Age"), start, time.Now())
	body, err := readJSONResponse(res)
	if err != nil {
		return nil, fmt.Errorf("匿名播放设备注册失败：%w", err)
	}
	d, err := parseRegistrationIdentity(body, cdid)
	if err != nil {
		return nil, fmt.Errorf("匿名播放设备注册失败：%w", err)
	}
	var cookies []string
	for _, cookie := range res.Cookies() {
		switch cookie.Name {
		case "install_id", "odin_tt", "ttreq", "store-region", "store-region-src":
			cookies = append(cookies, (&http.Cookie{Name: cookie.Name, Value: cookie.Value}).String())
		}
	}
	d.Cookie = strings.Join(cookies, "; ")
	return d, nil
}

func pkcs7(b []byte) []byte {
	n := aes.BlockSize - len(b)%aes.BlockSize
	return append(b, bytes.Repeat([]byte{byte(n)}, n)...)
}

var errEmpty = errors.New("接口返回空响应")

type apiStatusError struct {
	status  int
	retryAt time.Time
}

func (e *apiStatusError) Error() string { return fmt.Sprintf("HTTP %d", e.status) }

func doJSON(req *http.Request) ([]byte, error) {
	res, err := httpClient.Do(req)
	if err != nil {
		return nil, err
	}
	return readJSONResponse(res)
}

func readJSONResponse(res *http.Response) ([]byte, error) {
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		err := &apiStatusError{status: res.StatusCode}
		value := strings.TrimSpace(res.Header.Get("Retry-After"))
		if seconds, parseErr := strconv.ParseUint(value, 10, 32); parseErr == nil {
			err.retryAt = time.Now().Add(time.Duration(seconds) * time.Second)
		} else if at, parseErr := http.ParseTime(value); parseErr == nil {
			err.retryAt = at
		}
		return nil, err
	}
	body, err := io.ReadAll(io.LimitReader(res.Body, 4<<20))
	if err != nil {
		return nil, err
	}
	if len(bytes.TrimSpace(body)) == 0 {
		return nil, errEmpty
	}
	return body, nil
}

// signedJSON reuses the playback identity under a cancellable gate. Other
// SDK profiles keep fresh identities, isolated from playback. Configured
// playback routes are filtered through routeHealth so routes returning empty
// 200 bodies cool down instead of being hammered on every episode.
// isTransientNetworkError reports whether err is a connection-level
// failure (EOF, reset, timeout) worth retrying on another route or
// host, as opposed to a signing rejection (errEmpty) or a hard
// failure. A single dropped connection must not fail playback while
// other routes are healthy.
func isTransientNetworkError(err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) ||
		errors.Is(err, syscall.ECONNRESET) || errors.Is(err, syscall.ECONNREFUSED) ||
		errors.Is(err, syscall.EPIPE) || errors.Is(err, syscall.ETIMEDOUT) {
		return true
	}
	var netErr net.Error
	return errors.As(err, &netErr) && netErr.Timeout()
}

func signedJSON(ctx context.Context, api string, payload []byte) ([]byte, error) {
	ctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	pb := activeProfile().raw.Playback
	playback := isMobileV5PlaybackAPI(api, pb) || api == videoAPI || api == "https://api5-normal-hl.fqnovel.com/novel/player/multi_video_model/v1/" || api == "https://"+pb.FallbackHost+"/novel/player/multi_video_model/v1/"
	if playback {
		select {
		case playbackGate <- struct{}{}:
			defer func() { <-playbackGate }()
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
	body, err := signedJSONWithDevice(ctx, api, payload, playback)
	if err == nil {
		return body, nil
	}
	// Non-SDK fallback layers (v1.0.9): when every primary signed route
	// returned an empty 200, try the extra built-in routes before giving
	// up. They never touch the openhongguo SDK.
	if playback && (errors.Is(err, errEmpty) || isTransientNetworkError(err)) && ctx.Err() == nil {
		if vid := tabVIDFromPayload(payload); vid != "" {
			if fb, ferr := tryFallbackPlaybackRoutes(ctx, payload, vid); ferr == nil {
				return fb, nil
			} else if ferr != nil && !errors.Is(ferr, errEmpty) {
				return nil, ferr
			}
		}
	}
	return nil, err
}

// tabVIDFromPayload extracts the episode id from a multi_video_model
// request body (mixed_video_id_map["1004"][0]); "" when it is not one.
func tabVIDFromPayload(payload []byte) string {
	var modelRequest struct {
		Mixed map[string][]string `json:"mixed_video_id_map"`
	}
	if json.Unmarshal(payload, &modelRequest) != nil || len(modelRequest.Mixed["1004"]) != 1 || !vidPattern.MatchString(modelRequest.Mixed["1004"][0]) {
		return ""
	}
	return modelRequest.Mixed["1004"][0]
}

// fallbackPlaybackRoutes are the non-SDK fallback layers, tried in
// configured order after the primary routes (v5_post, v5_tab, v5_full,
// video_model_v5) all return empty 200s. All signing is in-tree.
//   - v5_player: mobile V5 signing, POST multi_video_model/player/v1
//     (MyDouyin's v5_player route; our v5_full uses the full 74532 profile
//     on the same endpoint, this one uses the mobile profile).
//   - v5: mobile V5 signing, POST multi_video_model/v1/
//     (MyDouyin's v5 route; same endpoint as legacy but a V5 envelope).
//   - legacy: legacy Medusa (v04.06.04) + real Argus 551 / Ladon,
//     POST multi_video_model/v1/, x-medusa KEPT — the service requires it
//     there since 2026-11-23 (MyDouyin PR #25); deleting it returns an
//     empty 200 (verified live 2026-12-07).
//
// After those, tryFactorPlaybackRoute runs as the true last resort:
// the factor proof (factor.go) in the full-mobile envelope on the
// single-video endpoint — a second field-13 signing path behind F13,
// verified live 2026-12-11. It is deliberately NOT gated by
// route_order: profiles hot-updated before factor existed do not list
// it, and gating on them would make the backup dead code exactly when
// it is needed. It only fires when every F13 route already returned
// empty, uses a fresh device identity, and cools down like other
// routes after an empty response so a total outage does not storm.
//
// REJECTED 2026-12-07: guoapp-style unsigned multi_video_model/v1/
// (random device id, four hosts, no signing headers) returns an empty 200
// on all four hosts live — guoapp's 2026-10-17 claim no longer holds, so
// the unsigned route was removed entirely, not shipped dormant. The
// djapi relay and login-cookie web layers were not added either (third-
// party relay / needs user credentials, untestable here).
var fallbackPlaybackRoutes = []string{"v5_player", "v5", "legacy"}

func tryFallbackPlaybackRoutes(ctx context.Context, payload []byte, vid string) ([]byte, error) {
	pb := activeProfile().raw.Playback
	var wanted []string
	for _, r := range selectActiveRoutes(pb.RouteOrder) {
		if routeInList(fallbackPlaybackRoutes, r) {
			wanted = append(wanted, r)
		}
	}
	dev := playbackDevice
	if dev == nil && len(wanted) > 0 {
		var err error
		if dev, err = newDevice(ctx); err != nil {
			return nil, err
		}
		playbackDevice = dev
	}
	var lastErr error
	for _, route := range wanted {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		var body []byte
		var err error
		switch route {
		case "v5_player":
			var req *http.Request
			req, err = signedMobileRequestURL(ctx, mobileVideoAPI, mobileVideoPayloadForAPI(vid, mobileVideoAPI), dev, signingNow())
			if err == nil {
				body, err = doJSONRoute(req, "v5_player")
			}
		case "v5":
			api := pb.AppAPIBase + "/novel/player/multi_video_model/v1/"
			var req *http.Request
			req, err = signedMobileRequestURL(ctx, api, mobileVideoPayloadForAPI(vid, api), dev, signingNow())
			if err == nil {
				body, err = doJSONRoute(req, "v5")
			}
		case "legacy":
			var req *http.Request
			req, err = signedRequest(ctx, pb.AppAPIBase+"/novel/player/multi_video_model/v1/", payload, dev, signingNow())
			if err == nil {
				body, err = doJSONRoute(req, "legacy")
			}
		}
		if err == nil {
			playbackDevice = dev
			recordRouteSuccess(route)
			return body, nil
		}
		lastErr = err
		if errors.Is(err, errEmpty) {
			recordRouteEmpty(route)
		}
	}
	// Every F13 route returned empty: last resort is the factor proof,
	// the second field-13 signing path. Only an empty response (the
	// signature-rejection shape) falls through to it; a transport or
	// HTTP error above is returned as-is.
	if lastErr == nil || errors.Is(lastErr, errEmpty) {
		if body, ferr := tryFactorPlaybackRoute(ctx, vid); ferr == nil {
			return body, nil
		} else if !errors.Is(ferr, errEmpty) {
			return nil, ferr
		}
		// Every identity collected empty responses; do not keep a
		// rejected one cached for the next episode.
		playbackDevice = nil
	}
	if lastErr == nil {
		lastErr = errEmpty
	}
	return nil, lastErr
}

// tryFactorPlaybackRoute retries one episode with the factor proof
// (signedFactorVideoModelRequest) on a fresh anonymous device — the
// exact shape verified live 2026-12-11. A fresh identity matters: the
// device that just collected empty responses on every F13 route may
// be poisoned, and the acceptance test registered fresh per arm.
func tryFactorPlaybackRoute(ctx context.Context, vid string) ([]byte, error) {
	if isRouteBlocked("factor") {
		return nil, errEmpty
	}
	dev, err := newDevice(ctx)
	if err != nil {
		return nil, err
	}
	req, _, err := signedFactorVideoModelRequest(ctx, vid, dev, signingNow())
	if err != nil {
		return nil, err
	}
	body, err := fullMobileJSONRoute(req, "factor")
	if err == nil {
		playbackDevice = dev
		recordRouteSuccess("factor")
		return body, nil
	}
	if errors.Is(err, errEmpty) {
		recordRouteEmpty("factor")
	}
	return nil, err
}

func routeInList(routes []string, name string) bool {
	for _, r := range routes {
		if r == name {
			return true
		}
	}
	return false
}

// The caller holds playbackGate when playback is true.
func signedJSONWithDevice(ctx context.Context, api string, payload []byte, playback bool) ([]byte, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	prof := activeProfile()
	pb := prof.raw.Playback
	var tabVID string
	if isMobileV5PlaybackAPI(api, pb) {
		tabVID = tabVIDFromPayload(payload)
		if tabVID == "" {
			return nil, errors.New("分集编号无效")
		}
	}
	var dev *device
	if playback {
		dev = playbackDevice
	}
	if dev == nil {
		var err error
		if dev, err = newDevice(ctx); err != nil {
			return nil, err
		}
		if playback {
			playbackDevice = dev
		}
	}

	activeRoutes := selectActiveRoutes(pb.RouteOrder)
	firstRoute := ""
	if len(activeRoutes) > 0 {
		firstRoute = activeRoutes[0]
	}
	allowSingle := tabVID != "" && routeInList(activeRoutes, "video_model_v5")
	preferSingle := allowSingle && firstRoute == "video_model_v5"
	if allowSingle && (preferSingle || dev.singleVideoModel) {
		req, err := signedSingleVideoModelRequest(ctx, tabVID, dev, signingNow())
		if err != nil {
			return nil, err
		}
		body, err := fullMobileJSONRoute(req, "video_model_v5")
		if err == nil {
			dev.singleVideoModel = true
			recordRouteSuccess("video_model_v5")
			return body, nil
		}
		if !errors.Is(err, errEmpty) && !isTransientNetworkError(err) {
			return nil, err
		}
		if errors.Is(err, errEmpty) {
			dev.singleVideoModel = false
			recordRouteEmpty("video_model_v5")
		}
		activeRoutes = selectActiveRoutes(pb.RouteOrder)
		if len(activeRoutes) > 0 {
			firstRoute = activeRoutes[0]
		}
	}

	allowPost := routeInList(activeRoutes, "v5_post") || tabVID == ""
	allowTab := tabVID != "" && routeInList(activeRoutes, "v5_tab")
	allowFull := tabVID != "" && routeInList(activeRoutes, "v5_full")
	preferFull := allowFull && firstRoute == "v5_full"
	fullProfile := tabVID != "" && (dev.fullPlayback || preferFull)
	tabOnly := tabVID != "" && !fullProfile && !allowPost && allowTab

	for attempt := 0; ; attempt++ {
		var body []byte
		var err error
		tabHost := ""
		if attempt == 1 && pb.FallbackHost != "" {
			tabHost = pb.FallbackHost
		}
		if fullProfile {
			var req *http.Request
			req, err = signedFullMobileRequest(ctx, payload, dev, signingNow())
			if err != nil {
				return nil, err
			}
			body, err = fullMobileJSONRoute(req, "v5_full")
			if err == nil {
				dev.fullPlayback = true
				recordRouteSuccess("v5_full")
				return body, nil
			}
		} else if tabOnly {
			var req *http.Request
			req, err = signedMobileTabRequestHost(ctx, tabVID, tabHost, dev, signingNow())
			if err != nil {
				return nil, err
			}
			body, err = doJSONRoute(req, "v5_tab")
			if err == nil {
				dev.fullPlayback = false
				recordRouteSuccess("v5_tab")
				return body, nil
			}
		} else if allowPost {
			var req *http.Request
			req, err = signedRequest(ctx, api, payload, dev, signingNow())
			if err != nil {
				return nil, err
			}
			body, err = doJSONRoute(req, "v5_post")
			if err == nil {
				dev.fullPlayback = false
				if tabVID != "" {
					recordRouteSuccess("v5_post")
				}
				return body, nil
			}
			if errors.Is(err, errEmpty) && tabVID != "" && allowTab {
				// The model route may be unavailable while the registered identity
				// still works on video_tab. Keep the deadline and exact episode.
				if treq, terr := signedMobileTabRequestHost(ctx, tabVID, tabHost, dev, signingNow()); terr == nil {
					body, err = doJSONRoute(treq, "v5_tab")
					if err == nil {
						dev.fullPlayback = false
						// Same identity succeeded on video_tab: cool down v5_post so
						// subsequent episodes go straight to the healthy route.
						recordRouteEmpty("v5_post")
						recordRouteSuccess("v5_tab")
						return body, nil
					}
				} else {
					err = terr
				}
			}
		} else {
			err = errEmpty
		}

		if playback && errors.Is(err, errEmpty) {
			playbackDevice = nil
		}
		if tabVID != "" && !fullProfile && allowFull && errors.Is(err, errEmpty) && attempt == 1 {
			if allowPost {
				recordRouteEmpty("v5_post")
			}
			if allowTab {
				recordRouteEmpty("v5_tab")
			}
			var req *http.Request
			req, err = signedFullMobileRequest(ctx, payload, dev, signingNow())
			if err == nil {
				body, err = fullMobileJSONRoute(req, "v5_full")
			}
			if err == nil {
				dev.fullPlayback = true
				playbackDevice = dev
				recordRouteSuccess("v5_full")
				return body, nil
			}
			if errors.Is(err, errEmpty) {
				recordRouteEmpty("v5_full")
			}
			if errors.Is(err, errEmpty) && allowSingle && !preferSingle {
				if sreq, serr := signedSingleVideoModelRequest(ctx, tabVID, dev, signingNow()); serr == nil {
					if sbody, sdoErr := fullMobileJSONRoute(sreq, "video_model_v5"); sdoErr == nil {
						dev.singleVideoModel = true
						playbackDevice = dev
						recordRouteSuccess("video_model_v5")
						return sbody, nil
					} else if errors.Is(sdoErr, errEmpty) {
						recordRouteEmpty("video_model_v5")
					}
				}
			}
			return body, err
		}
		if (!errors.Is(err, errEmpty) && !isTransientNetworkError(err)) || attempt == 1 {
			if errors.Is(err, errEmpty) {
				if fullProfile {
					recordRouteEmpty("v5_full")
				} else {
					if allowPost {
						recordRouteEmpty("v5_post")
					}
					if allowTab {
						recordRouteEmpty("v5_tab")
					}
				}
			}
			if errors.Is(err, errEmpty) && allowSingle && !preferSingle {
				if sreq, serr := signedSingleVideoModelRequest(ctx, tabVID, dev, signingNow()); serr == nil {
					if sbody, sdoErr := fullMobileJSONRoute(sreq, "video_model_v5"); sdoErr == nil {
						dev.singleVideoModel = true
						playbackDevice = dev
						recordRouteSuccess("video_model_v5")
						return sbody, nil
					} else if errors.Is(sdoErr, errEmpty) {
						recordRouteEmpty("video_model_v5")
					}
				}
			}
			return nil, err
		}
		timer := time.NewTimer(300 * time.Millisecond)
		select {
		case <-ctx.Done():
			timer.Stop()
			return nil, ctx.Err()
		case <-timer.C:
		}
		if dev, err = newDevice(ctx); err != nil {
			return nil, err
		}
		if playback {
			playbackDevice = dev
		}
		// Switch host on retry without ever downgrading a V5 playback path to V3.
		if tabVID != "" && pb.PreloadVideoAPI != "" && api == pb.PreloadVideoAPI && pb.MobileVideoAPI != "" && pb.MobileVideoAPI != api {
			api = pb.MobileVideoAPI
		} else if pb.FallbackHost != "" {
			api = replaceURLHost(api, pb.FallbackHost)
		}
	}
}

// loadVideoModel uses v5 player signing for both POST and video_tab recovery.
func loadVideoModel(ctx context.Context, vid string) (*videoInfo, error) {
	api := primaryMobileVideoAPI(activeProfile().raw.Playback)
	body, err := signedJSON(ctx, api, mobileVideoPayloadForAPI(vid, api))
	if err != nil {
		return nil, err
	}
	return parseVideoModel(body, vid)
}

func parseVideoModel(body []byte, vid string) (*videoInfo, error) {
	var res struct {
		Code json.Number                `json:"code"`
		Data map[string]json.RawMessage `json:"data"`
	}
	if err := json.Unmarshal(body, &res); err != nil {
		return nil, errors.New("播放接口返回无效数据")
	}
	if c := res.Code.String(); c != "" && c != "0" {
		return nil, errors.New("接口暂未提供本集播放信息")
	}
	if nested, ok := res.Data["video_model_data"]; ok {
		if err := json.Unmarshal(nested, &res.Data); err != nil {
			return nil, errors.New("播放接口返回无效数据")
		}
	}
	if nested, ok := res.Data["1004"]; ok {
		if err := json.Unmarshal(nested, &res.Data); err != nil {
			return nil, errors.New("播放接口返回无效数据")
		}
	}
	var modelJSON []byte
	if flat, ok := res.Data["video_model"]; ok && len(bytes.TrimSpace(flat)) > 0 {
		modelJSON = flat
	} else {
		var entry struct {
			VideoModel json.RawMessage `json:"video_model"`
		}
		if err := json.Unmarshal(res.Data[vid], &entry); err != nil || len(entry.VideoModel) == 0 {
			return nil, errors.New("接口未返回本集片源")
		}
		modelJSON = []byte(entry.VideoModel)
	}
	var s string
	if json.Unmarshal(modelJSON, &s) == nil {
		modelJSON = []byte(s)
	}
	var model videoInfo
	if err := json.Unmarshal(modelJSON, &model); err != nil {
		return nil, errors.New("片源数据无法解析")
	}
	return &model, nil
}

// PlayInfo is where an episode's media is and how to decrypt it.
type PlayInfo struct {
	VID string
	URL string
	// BackupURLs belong to the same rendition and use the same content key.
	BackupURLs []string
	// AudioURL is populated for segmented DASH full-length titles with a
	// separate audio track; empty for normal single-file episodes.
	AudioURL   string
	ContentKey string // hex AES-128 key for CENC, empty when not encrypted
	Codec      string
	Quality    string
	UserAgent  string
	// Width and Height of the picture, when the API tells them.
	Width, Height int
	// Qualities are the episode's resolutions, as the shorter side in
	// pixels, highest first.
	Qualities []int
}

// ResolvePlay asks the app API for an episode's media, of the highest
// resolution up to maxPx (the shorter side in pixels; 0 for any), or of
// the lowest when every one is higher. When every route returns an empty
// response and a newer signed protocol policy is available remotely, it
// refreshes the policy once (subject to cooldown) and retries.
func ResolvePlay(ctx context.Context, vid string, maxPx int) (*PlayInfo, error) {
	if !vidPattern.MatchString(vid) {
		return nil, errors.New("分集编号无效")
	}
	info, err := resolvePlayOnce(ctx, vid, maxPx)
	if err != nil && errors.Is(err, errEmpty) && ctx.Err() == nil && maybeAutoRefreshProtocol(ctx) {
		return resolvePlayOnce(ctx, vid, maxPx)
	}
	return info, err
}

func resolvePlayOnce(ctx context.Context, vid string, maxPx int) (*PlayInfo, error) {
	ctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	// Attempts recorded by the playback routes (route, path, status, body
	// length, logid, timing) are attached to an empty-response error below,
	// so the next signing failure carries its own diagnostics.
	ctx, rec := withAttemptRecorder(ctx)
	prof := activeProfile()
	pb := prof.raw.Playback
	model, err := loadVideoModel(ctx, vid)
	if err != nil {
		err = withPlaybackDiagnostics(err, rec)
		if _, ok := err.(*gatewayError); ok {
			log.Printf("hongguo: playback empty response vid=%s %s", vid, err)
		}
		return nil, fmt.Errorf("取源失败：%w", err)
	}
	rows := model.rows()
	inline := len(rows) > 0
	info := *model
	ua := pb.PlaybackUA
	if !inline || !hasCompatibleVideo(rows) {
		if inline && (!prof.codecNegOn || parseFallback(model.FallbackAPI) == "") {
			return nil, errors.New("本集暂未提供兼容的 H.264/HEVC 片源")
		}
		fallback, err := loadFallbackVideoInfo(ctx, model, inline)
		if err != nil {
			return nil, err
		}
		info = *fallback
		rows = info.rows()
		ua = pb.VideoUA
	}
	type cand struct {
		item   videoItem
		codec  string
		rank   int
		pixels int
		w, h   int
	}
	var cands []cand
	for _, it := range rows {
		codec, rank := compatibleVideoCodec(it)
		if rank == 2 {
			continue
		}
		w, h := it.size()
		px := min(w, h)
		if px == 0 {
			px, _ = strconv.Atoi(regexp.MustCompile(`\d+`).FindString(firstNonEmpty(it.QualityDesc, it.Definition, it.VideoMeta.Definition)))
		}
		cands = append(cands, cand{it, codec, rank, px, w, h})
	}
	if len(cands) == 0 {
		return nil, errors.New("本集暂未提供兼容的 H.264/HEVC 片源")
	}
	// Highest resolution first; H.264 before HEVC at the same resolution.
	sort.SliceStable(cands, func(i, j int) bool {
		if cands[i].pixels != cands[j].pixels {
			return cands[i].pixels > cands[j].pixels
		}
		return cands[i].rank < cands[j].rank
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
		if len(fit) == 0 { // all higher: the lowest
			low := cands[len(cands)-1].pixels
			for _, c := range cands {
				if c.pixels == low {
					fit = append(fit, c)
				}
			}
		}
		cands = fit
	}
	audioURL := info.resolveAudioURL()
	var lastErr error
	for _, c := range cands {
		spade := firstNonEmpty(c.item.SpadeA, c.item.EncryptInfo.SpadeA)
		key := ""
		if spade != "" {
			k, err := deriveContentKey(spade)
			if err != nil {
				lastErr = err
				continue
			}
			key = hex.EncodeToString(k)
		}
		var urls []string
		seen := map[string]bool{}
		for _, raw := range append([]string{c.item.MainURL, c.item.BackupURL}, c.item.BackupURLList...) {
			if raw == "" {
				continue
			}
			media := cleanURL(raw)
			if info.KeySeed != "" {
				seed, err := base64.StdEncoding.DecodeString(info.KeySeed)
				if err != nil {
					lastErr = err
					continue
				}
				if media, err = decryptSpadeURL(raw, seed); err != nil {
					lastErr = err
					continue
				}
			}
			if err := checkMediaURL(media); err != nil {
				lastErr = err
				continue
			}
			if !seen[media] {
				seen[media] = true
				urls = append(urls, media)
				if len(urls) == maxMediaURLs {
					break
				}
			}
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
		return &PlayInfo{VID: vid, URL: urls[0], BackupURLs: urls[1:], AudioURL: audioURL, ContentKey: key, Codec: codec, Quality: quality, UserAgent: ua, Width: c.w, Height: c.h, Qualities: qualities}, nil
	}
	if lastErr == nil {
		lastErr = errors.New("本集片源地址无法解析")
	}
	return nil, lastErr
}

type videoMeta struct {
	CodecType  string  `json:"codec_type"`
	Definition string  `json:"definition"`
	VWidth     flexInt `json:"vwidth"`
	VHeight    flexInt `json:"vheight"`
	Width      flexInt `json:"width"`
	Height     flexInt `json:"height"`
}

type videoItem struct {
	MainURL       string   `json:"main_url"`
	BackupURL     string   `json:"backup_url"`
	BackupURLList []string `json:"backup_url_list"`
	CodecType     string   `json:"codec_type"`
	QualityDesc   string   `json:"quality_desc"`
	Definition    string   `json:"definition"`
	SpadeA        string   `json:"spade_a"`
	EncryptInfo   struct {
		SpadeA string `json:"spade_a"`
	} `json:"encrypt_info"`
	VWidth    flexInt   `json:"vwidth"`
	VHeight   flexInt   `json:"vheight"`
	Width     flexInt   `json:"width"`
	Height    flexInt   `json:"height"`
	VideoMeta videoMeta `json:"video_meta"`
}

func (it videoItem) size() (int, int) {
	for _, p := range [][2]flexInt{{it.VWidth, it.VHeight}, {it.Width, it.Height}, {it.VideoMeta.VWidth, it.VideoMeta.VHeight}, {it.VideoMeta.Width, it.VideoMeta.Height}} {
		if p[0] > 0 && p[1] > 0 {
			return int(p[0]), int(p[1])
		}
	}
	return 0, 0
}

type videoInfo struct {
	VideoID     string          `json:"video_id"`
	Duration    flexFloat       `json:"video_duration"`
	VideoList   json.RawMessage `json:"video_list"`
	Dynamic     json.RawMessage `json:"dynamic_video"`
	FallbackAPI json.RawMessage `json:"fallback_api"`
	KeySeed     string          `json:"key_seed"`
}

func compatibleVideoCodec(it videoItem) (string, int) {
	codec := strings.ToLower(firstNonEmpty(it.CodecType, it.VideoMeta.CodecType))
	switch codec {
	case "h264", "avc", "avc1":
		return codec, 0
	case "hevc", "h265", "hvc1", "hev1", "bytevc1":
		return codec, 1
	default:
		return codec, 2
	}
}

func hasCompatibleVideo(rows []videoItem) bool {
	for _, it := range rows {
		if _, rank := compatibleVideoCodec(it); rank < 2 {
			return true
		}
	}
	return false
}

func validVideoIdentity(v *videoInfo) bool {
	duration := float64(v.Duration)
	return strings.TrimSpace(v.VideoID) != "" && duration > 0 && !math.IsNaN(duration) && !math.IsInf(duration, 0)
}

// The model's video-info URL can negotiate HEVC even when all inline rows are
// ByteVC2. Preserve the resource and authorization, changing only codec_type.
// A negotiated model must identify the same content and full duration.
// When a negotiated model still carries no compatible codec, further
// codec_type values are tried in turn (protocol fact verified live
// 2026-12-12: the endpoint accepts codec_type and force_codec=h264);
// transport/business/identity failures stop immediately.
func loadFallbackVideoInfo(ctx context.Context, model *videoInfo, negotiate bool) (*videoInfo, error) {
	pb := activeProfile().raw.Playback
	raw := parseFallback(model.FallbackAPI)
	if raw == "" {
		return nil, errors.New("接口未返回本集片源地址")
	}
	base, err := url.Parse(raw)
	if err != nil || !trustedVideoInfoURL(base) {
		return nil, errors.New("片源返回了不受支持的视频信息地址")
	}
	if !negotiate {
		return fetchFallbackVideoInfo(ctx, base, model, false)
	}
	if !validVideoIdentity(model) {
		return nil, errors.New("无法确认本集片源编号和完整时长")
	}
	target := firstNonEmpty(pb.CodecNegotiation.TargetCodecType, "1")
	variants := []url.Values{
		{"codec_type": {target}},
		{"codec_type": {"0"}, "force_codec": {"h264"}},
		{"codec_type": {"3"}},
	}
	var last *videoInfo
	for _, variant := range variants {
		u := *base
		q := u.Query()
		for k, values := range variant {
			q[k] = append([]string(nil), values...)
		}
		u.RawQuery = q.Encode()
		info, err := fetchFallbackVideoInfo(ctx, &u, model, true)
		if err != nil {
			return nil, err
		}
		last = info
		if hasCompatibleVideo(info.rows()) {
			return info, nil
		}
	}
	return last, nil
}

func fetchFallbackVideoInfo(ctx context.Context, u *url.URL, model *videoInfo, negotiate bool) (*videoInfo, error) {
	pb := activeProfile().raw.Playback
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if err != nil {
		return nil, errors.New("视频信息地址格式无效")
	}
	req.Header.Set("User-Agent", pb.VideoUA)
	client := *httpClient
	previousRedirect := client.CheckRedirect
	client.CheckRedirect = func(req *http.Request, via []*http.Request) error {
		if !trustedVideoInfoURL(req.URL) {
			return errors.New("视频信息重定向地址不受支持")
		}
		if len(via) >= 10 {
			return errors.New("视频信息重定向次数过多")
		}
		if previousRedirect != nil {
			return previousRedirect(req, via)
		}
		return nil
	}
	res, err := client.Do(req)
	if err != nil {
		// The video-info URL includes authorization parameters. Preserve the
		// cause without copying that URL into the player's error message.
		var requestError *url.Error
		if errors.As(err, &requestError) {
			err = requestError.Err
		}
		return nil, fmt.Errorf("取源失败：%w", err)
	}
	body, err := readJSONResponse(res)
	if err != nil {
		return nil, fmt.Errorf("取源失败：%w", err)
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	var outer struct {
		Code      json.Number `json:"code"`
		VideoInfo struct {
			Code json.Number `json:"code"`
			Data videoInfo   `json:"data"`
		} `json:"video_info"`
	}
	if err := json.Unmarshal(body, &outer); err != nil {
		return nil, errors.New("片源数据无法解析")
	}
	for _, code := range []json.Number{outer.Code, outer.VideoInfo.Code} {
		if c := code.String(); c != "" && c != "0" {
			return nil, errors.New("接口暂未提供本集播放信息")
		}
	}
	info := &outer.VideoInfo.Data
	if negotiate && (!validVideoIdentity(info) || info.VideoID != model.VideoID || math.Abs(float64(info.Duration-model.Duration)) > 0.5) {
		return nil, errors.New("备用片源编号或完整时长与本集不符")
	}
	return info, nil
}

func trustedVideoInfoURL(u *url.URL) bool {
	if u == nil || u.Scheme != "https" || u.User != nil || (u.Port() != "" && u.Port() != "443") || u.Fragment != "" {
		return false
	}
	host := strings.ToLower(u.Hostname())
	if !hostMatchesAny(host, trustedVideoInfoSuffixes) {
		return false
	}
	return hostMatchesAny(host, activeProfile().raw.Playback.AllowedVideoInfoDomains)
}

// rows reads video_list (an object keyed by rendition or an array) and falls
// back to dynamic_video.dynamic_video_list for segmented DASH titles.
func (v videoInfo) rows() []videoItem {
	var arr []videoItem
	if json.Unmarshal(v.VideoList, &arr) == nil && len(arr) > 0 {
		return arr
	}
	var obj map[string]videoItem
	if json.Unmarshal(v.VideoList, &obj) == nil && len(obj) > 0 {
		keys := make([]string, 0, len(obj))
		for k := range obj {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			arr = append(arr, obj[k])
		}
		return arr
	}
	if raw := bytes.TrimSpace(v.Dynamic); len(raw) > 0 && string(raw) != "null" {
		var dyn struct {
			VideoList []videoItem `json:"dynamic_video_list"`
		}
		if json.Unmarshal(raw, &dyn) == nil && len(dyn.VideoList) > 0 {
			return dyn.VideoList
		}
	}
	return arr
}

func (v videoInfo) resolveAudioURL() string {
	raw := bytes.TrimSpace(v.Dynamic)
	if len(raw) == 0 || string(raw) == "null" {
		return ""
	}
	var dyn struct {
		AudioList []videoItem `json:"dynamic_audio_list"`
	}
	if json.Unmarshal(raw, &dyn) != nil || len(dyn.AudioList) == 0 {
		return ""
	}
	rawURL := dyn.AudioList[0].MainURL
	if rawURL == "" {
		return ""
	}
	audio := cleanURL(rawURL)
	if v.KeySeed != "" {
		seed, err := base64.StdEncoding.DecodeString(v.KeySeed)
		if err != nil {
			return ""
		}
		if audio, err = decryptSpadeURL(rawURL, seed); err != nil {
			return ""
		}
	}
	if checkMediaURL(audio) != nil {
		return ""
	}
	return audio
}

func parseFallback(raw json.RawMessage) string {
	var s string
	if json.Unmarshal(raw, &s) == nil {
		var inner struct {
			FallbackAPI string `json:"fallback_api"`
		}
		if json.Unmarshal([]byte(s), &inner) == nil && inner.FallbackAPI != "" {
			return inner.FallbackAPI
		}
		return strings.TrimSpace(s)
	}
	var arr []string
	if json.Unmarshal(raw, &arr) == nil && len(arr) > 0 {
		return strings.TrimSpace(arr[0])
	}
	var obj struct {
		FallbackAPI string `json:"fallback_api"`
	}
	_ = json.Unmarshal(raw, &obj)
	return strings.TrimSpace(obj.FallbackAPI)
}

func firstNonEmpty(values ...string) string {
	for _, v := range values {
		if strings.TrimSpace(v) != "" {
			return strings.TrimSpace(v)
		}
	}
	return ""
}

func checkMediaURL(raw string) error {
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "https" || u.User != nil || (u.Port() != "" && u.Port() != "443") {
		return errors.New("片源地址格式无效")
	}
	host := u.Hostname()
	if hostMatchesAny(host, trustedMediaSuffixes) && hostMatchesAny(host, activeProfile().raw.Playback.AllowedMediaDomains) {
		return nil
	}
	return errors.New("片源返回了不受支持的服务地址")
}

// deriveContentKey turns a spade_a into the media's AES-128 key. It
// normalizes URL-safe base64 and padding (smovie's spade_a values may use
// - and _ and omit padding), then uses the vendored DRM derivation
// (internal/drm, ported from openhongguo) which also handles the app_v2 /
// web_v2 scheme the old inline version did not.
func deriveContentKey(value string) ([]byte, error) {
	s := strings.NewReplacer("-", "+", "_", "/").Replace(strings.TrimSpace(value))
	k, err := drm.Derive(padBase64(s))
	if err != nil {
		return nil, errors.New("解密密钥派生失败")
	}
	key, err := hex.DecodeString(k.Hex)
	if err != nil || len(key) != 16 {
		return nil, errors.New("视频密钥格式无效")
	}
	return key, nil
}

func padBase64(s string) string {
	if m := len(s) % 4; m != 0 {
		s += strings.Repeat("=", 4-m)
	}
	return s
}

// decryptSpadeURL decrypts a media URL encrypted with the model's key_seed.
func decryptSpadeURL(value string, seed []byte) (string, error) {
	raw, err := base64.StdEncoding.DecodeString(padBase64(strings.TrimSpace(value)))
	if err != nil {
		return "", errors.New("spade URL 无法解码")
	}
	if len(raw) < 5 || raw[0] != 0xa8 || raw[2] != 0x01 || raw[3] != 0x00 {
		return "", errors.New("spade URL header format error")
	}
	n := (len(raw) - 4) / 16 * 16
	if n == 0 {
		return "", errors.New("spade URL ciphertext has no complete block")
	}
	h1 := sha512.Sum512(seed)
	h2 := sha512.Sum512(append(h1[:], kdfSalt...))
	block, _ := aes.NewCipher(h2[:16])
	plain := make([]byte, n)
	cipher.NewCBCDecrypter(block, h2[16:32]).CryptBlocks(plain, raw[4:4+n])
	if p := int(plain[len(plain)-1]); p >= 1 && p <= 16 && p <= len(plain) {
		plain = plain[:len(plain)-p]
	}
	return string(bytes.TrimRight(plain, "\x00")), nil
}

// FFmpeg finds ffmpeg, also where Homebrew puts it, which apps opened from
// Finder do not have on their PATH.
func FFmpeg() string {
	if p, err := exec.LookPath("ffmpeg"); err == nil {
		return p
	}
	for _, p := range []string{"/opt/homebrew/bin/ffmpeg", "/usr/local/bin/ffmpeg", "/usr/bin/ffmpeg"} {
		if _, err := os.Stat(p); err == nil {
			return p
		}
	}
	return ""
}
