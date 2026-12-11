// SPDX-License-Identifier: GPL-3.0-only
// JSON device registration: the second registration route.
//
// The primary route (registerDeviceTTData) posts the tt-data binary
// envelope. The JSON route posts the same ss_app_log payload as plain
// JSON to log.snssdk.com with only basic SDK headers (x-khronos,
// x-argus placeholder, sdkGorgon) — no binary envelope. It is the
// fallback the WeBox Hongguo source uses when tt-data returns HTTP 200
// with missing/invalid device ids (hongguo-compare REPORT §4.1), and
// registerDevice falls back to it on any tt-data failure so device
// registration is no longer a single point of failure. The profile is
// the 7.3.9.32 Xiaomi one that route is known to accept; the returned
// identity is then used with our normal playback profiles.
package hongguo

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"
)

const (
	jsonRegisterURL = "https://log.snssdk.com/service/2/device_register/"
	jsonRegisterUA  = "com.phoenix.read/73932 (Linux; U; Android 14; zh_CN; 23127PN0CC; Build/UKQ1.230804.001; Cronet/TTNetVersion:8d40f833 2026-03-03 QuicVersion:21ac1950 2025-11-18)"
)

// registerDevice registers an anonymous device, tt-data first and the
// JSON route as fallback.
func registerDevice(ctx context.Context) (*device, error) {
	ttCtx, cancel := context.WithTimeout(ctx, 6*time.Second)
	d, err := registerDeviceTTData(ttCtx)
	cancel()
	if err == nil || !jsonRegisterFallbackOn {
		return d, err
	}
	// Respect an explicit rate-limit/backoff signal and caller
	// cancellation: hammering the second route then helps nobody.
	var status *apiStatusError
	if errors.As(err, &status) && status.status == http.StatusTooManyRequests {
		return nil, err
	}
	if ctx.Err() != nil {
		return nil, err
	}
	jsonCtx, cancel := context.WithTimeout(ctx, 6*time.Second)
	defer cancel()
	d, jsonErr := registerDeviceJSON(jsonCtx)
	if jsonErr != nil {
		return nil, fmt.Errorf("%w（JSON 注册兜底也失败：%v）", err, jsonErr)
	}
	return d, nil
}

func registerDeviceJSON(ctx context.Context) (*device, error) {
	now := signingNow()
	cdid := randomUUID()
	openudid := randomHex(8)
	query := "aid=8662&app_name=novelread&version_code=73932&version_name=7.3.9.32&device_platform=android&os=android&ssmix=a" +
		"&language=zh&channel=xiaomi_8662_64&device_type=23127PN0CC&device_brand=Xiaomi&resolution=1200*2670&dpi=460" +
		"&host_abi=arm64-v8a&manifest_version_code=73932&update_version_code=73932&ac=wifi&app_type=normal&cpu_support64=true" +
		"&os_api=34&os_version=14&cdid=" + cdid + "&openudid=" + openudid
	header := map[string]any{
		"display_name": "红果短剧", "aid": 8662, "channel": "xiaomi_8662_64", "package": "com.phoenix.read",
		"app_version": "7.3.9.32", "version_code": 73932, "manifest_version_code": 73932, "update_version_code": 73932,
		"sdk_version": "3.9.5", "sdk_target_version": 34, "os": "Android", "os_version": "14", "os_api": 34,
		"device_model": "23127PN0CC", "device_brand": "Xiaomi", "device_manufacturer": "Xiaomi",
		"cpu_abi": "arm64-v8a", "release_build": "UKQ1.230804.001", "density_dpi": 460, "display_density": "xxhdpi",
		"resolution": "2670x1200", "language": "zh", "timezone": 8, "region": "CN", "tz_name": "Asia/Shanghai",
		"cdid": cdid, "openudid": openudid, "clientudid": randomUUID(), "google_aid": "", "req_id": randomUUID(),
	}
	// encoding/json marshals maps with sorted keys, matching the sorted
	// JSON the route is known to accept.
	payload, _ := json.Marshal(map[string]any{
		"magic_tag": "ss_app_log", "header": header, "_gen_time": now.Unix(),
	})
	ts := uint32(now.Unix())
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, jsonRegisterURL+"?"+query, bytes.NewReader(payload))
	if err != nil {
		return nil, err
	}
	for k, v := range map[string]string{
		"User-Agent":   jsonRegisterUA,
		"Content-Type": "application/json; charset=utf-8",
		"sdk-version":  "2",
		"x-khronos":    strconv.FormatUint(uint64(ts), 10),
		"x-argus":      base64.StdEncoding.EncodeToString(le32(ts)),
		"x-gorgon":     sdkGorgon(query, payload, ts, uint16(random32()), 0x8144, [4]byte{0, 3, 10, 4}),
	} {
		req.Header.Set(k, v)
	}
	start := time.Now()
	res, err := httpClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("JSON 设备注册失败：%w", err)
	}
	observeServerClock(res.Header.Get("Date"), res.Header.Get("Age"), start, time.Now())
	body, err := readJSONResponse(res)
	if err != nil {
		return nil, fmt.Errorf("JSON 设备注册失败：%w", err)
	}
	d, err := parseRegistrationIdentity(body, cdid)
	if err != nil {
		return nil, fmt.Errorf("JSON 设备注册失败：%w", err)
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

// parseRegistrationIdentity extracts device_id/install_id from a
// registration response, accepting the *_str spellings and iid aliases.
func parseRegistrationIdentity(body []byte, cdid string) (*device, error) {
	var dataRes map[string]any
	dec := json.NewDecoder(bytes.NewReader(body))
	dec.UseNumber()
	if err := dec.Decode(&dataRes); err != nil {
		return nil, errors.New("响应无效")
	}
	id := func(names ...string) string {
		for _, k := range names {
			switch v := dataRes[k].(type) {
			case string:
				if vidPattern.MatchString(v) && strings.Trim(v, "0") != "" {
					return v
				}
			case json.Number:
				if s := v.String(); vidPattern.MatchString(s) && strings.Trim(s, "0") != "" {
					return s
				}
			}
		}
		return ""
	}
	d := &device{
		DeviceID: id("device_id_str", "device_id"),
		IID:      id("install_id_str", "install_id", "iid_str", "iid"),
		CDID:     cdid,
	}
	if d.DeviceID == "" || d.IID == "" {
		return nil, errors.New("未返回设备编号")
	}
	return d, nil
}
