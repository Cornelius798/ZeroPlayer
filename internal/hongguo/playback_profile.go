// SPDX-License-Identifier: GPL-3.0-only
// Full V5 playback wire context follows hongguo-drama b20413b,
// scripts/sdk-playback/vendor/phone_account/phone_sdk_bootstrap_v5.py.
// The existing Go branch-12 digest and carrier match the pinned official SDK.
// Requests bind directly to our anonymous registration; no SDK binary or
// session token is loaded.
package hongguo

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/md5"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"math/bits"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
)

func fullMobileParams(dev *device) url.Values {
	prof := activeProfile()
	pb := prof.raw.Playback
	q := url.Values{}
	for k, v := range prof.baseDeviceQuery() {
		q.Set(k, v)
	}
	for k, v := range map[string]string{
		"device_id": dev.DeviceID, "iid": dev.IID, "cdid": dev.CDID,
		"version_code": pb.FullVersionCode, "version_name": pb.FullVersionName, "manifest_version_code": pb.FullVersionCode,
		"update_version_code": pb.FullVersionCode, "rom_version": "W528JS release-keys",
		"device_type": pb.Register.DeviceModel, "device_brand": pb.Register.DeviceBrand,
	} {
		q.Set(k, v)
	}
	return q
}

func fullMobileDeviceProof(dev *device) []byte {
	reg := activeProfile().raw.Playback.Register
	proof := proto(sf(1, 1), sf(2, 2), sf(3, "8662"), sf(4, dev.DeviceID), sf(5, dev.CDID), sf(6, "!noperm!"),
		sf(7, -888888), sf(8, -888888), sf(9, 3), sf(10, -888888), sf(11, "!notset!"), sf(12, "Asia/Shanghai,8"), sf(13, "zh_CN"), sf(14, 4))
	// Fixed SDK sensor defaults, not readings from the user's computer.
	for i, v := range []float32{255.24993896484375, 35.58599090576172, 3.467449188232422, 3.467449188232422, 255.1754913330078, 42.17544174194336} {
		proof = binary.AppendUvarint(proof, uint64((16+i)<<3|5))
		proof = binary.LittleEndian.AppendUint32(proof, math.Float32bits(v))
	}
	return join(proof, proto(sf(22, "16"), sf(23, 41), sf(24, 36), sf(25, signingStarted), sf(26, signingStarted),
		sf(27, signingStarted), sf(28, signingStarted+2), sf(29, -1), sf(30, reg.DeviceModel), sf(31, reg.DeviceBrand),
		sf(32, reg.DeviceModel), sf(33, reg.DeviceModel), sf(34, reg.DeviceBrand), sf(35, reg.DeviceBrand), sf(36, reg.DeviceBrand), sf(38, 31)))
}

func signedFullMobileRequest(ctx context.Context, payload []byte, dev *device, now time.Time) (*http.Request, error) {
	prof := activeProfile()
	pb := prof.raw.Playback
	m5 := pb.MedusaV5
	q := fullMobileParams(dev)
	var model map[string]any
	if err := json.Unmarshal(payload, &model); err != nil {
		return nil, errors.New("播放请求无效")
	}
	biz, ok := model["biz_param"].(map[string]any)
	if !ok {
		return nil, errors.New("播放请求无效")
	}
	biz["device_level"] = pb.FullDeviceLevel
	payload, _ = json.Marshal(model)
	var compressed bytes.Buffer
	zw := gzip.NewWriter(&compressed)
	_, _ = zw.Write(payload)
	_ = zw.Close()
	body := compressed.Bytes()
	ts := uint32(now.Unix())
	bh := md5.Sum(body)
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	// All 16 F13 selectors are implemented: natural ticket, no search.
	q.Set("_rticket", strconv.FormatInt(now.UnixMilli(), 10))
	query := strings.ReplaceAll(q.Encode(), "+", "%20")
	qh := sm3([]byte(query))
	proof := hashF13Profile(qh, bh[:], ts, true)
	medusa := buildFullMobileMedusa(q, ts, dev, now, qh, proof)
	var checksum uint64
	for _, b := range []byte(m5.License) {
		checksum ^= uint64(b)
		for i := 0; i < 8; i++ {
			if checksum&1 != 0 {
				checksum = checksum>>1 ^ 0x95ac9329ac4bc9b5
			} else {
				checksum >>= 1
			}
		}
	}
	allocation := uint64(random32())<<32 | uint64(random32())
	next := uint32(bits.RotateLeft64((allocation&^15)^checksum^uint64(ts), 4))
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, pb.AppAPIBase+"/novel/player/multi_video_model/player/v1?"+query, bytes.NewReader(body))
	if err != nil {
		return nil, errors.New("SDK 请求格式无效")
	}
	for k, v := range map[string]string{
		"Content-Type": "application/json; charset=utf-8", "Accept": "application/json", "Content-Encoding": "gzip", "x-tt-request-tag": "t=0;n=0", "x-ss-dp": "8662",
		"x-khronos": strconv.FormatUint(uint64(ts), 10), "x-argus": base64.StdEncoding.EncodeToString(le32(ts)),
		"x-ladon": base64.StdEncoding.EncodeToString(be32(next)), "x-gorgon": fullMobileGorgon(query, body, ts, uint16(random32())),
		"x-helios": heliosWithLicense(ts, random32(), m5.License), "x-medusa": medusa, "x-ss-stub": strings.ToUpper(hex.EncodeToString(bh[:])),
		"x-vc-bdturing-sdk-version": "4.0.3.cn", "x-tt-trace-id": "00-" + randomHex(16) + "-" + randomHex(8) + "-01",
		"User-Agent":        pb.FullMobileUA,
		"x-reading-request": fmt.Sprintf("%d-%d", now.UnixMilli(), 100000000+random32()%900000000),
		"x-ss-req-ticket":   strconv.FormatInt(now.UnixMilli(), 10),
	} {
		req.Header.Set(k, v)
	}
	cookies := map[string]string{"install_id": dev.IID, "store-region-src": "did"}
	cookieRequest := &http.Request{Header: http.Header{"Cookie": {dev.Cookie}}}
	for _, cookie := range cookieRequest.Cookies() {
		switch cookie.Name {
		case "odin_tt", "ttreq", "store-region":
			cookies[cookie.Name] = cookie.Value
		}
	}
	for name, value := range cookies {
		req.AddCookie(&http.Cookie{Name: name, Value: value})
	}
	req.Header.Set("x-tt-store-region", firstNonEmpty(cookies["store-region"], "cn"))
	req.Header.Set("x-tt-store-region-src", "did")
	return req, nil
}

func fullMobileJSON(req *http.Request) ([]byte, error) {
	return fullMobileJSONRoute(req, "")
}

// fullMobileJSONRoute is fullMobileJSON for one named playback route: it
// performs the request and records the gateway's response (status, body
// length, logid, timing) into the recorder attached to req's context.
// Diagnostics only; the request, decryption and error behaviour are
// unchanged.
func fullMobileJSONRoute(req *http.Request, route string) ([]byte, error) {
	client := *httpClient
	client.Jar = nil
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	res, err := client.Do(req)
	if err != nil {
		var u *url.Error
		if errors.As(err, &u) {
			err = u.Err
		}
		recordPlaybackAttempt(req.Context(), route, req, nil, 0)
		return nil, err
	}
	if res.StatusCode != http.StatusOK {
		body, rerr := readJSONResponse(res)
		recordPlaybackAttempt(req.Context(), route, req, res, len(body))
		return body, rerr
	}
	defer res.Body.Close()
	body, err := io.ReadAll(io.LimitReader(res.Body, (4<<20)+1))
	if err != nil {
		recordPlaybackAttempt(req.Context(), route, req, res, 0)
		return nil, err
	}
	recordPlaybackAttempt(req.Context(), route, req, res, len(body))
	if err := req.Context().Err(); err != nil {
		return nil, err
	}
	if int64(len(body)) > 4<<20 {
		return nil, errors.New("播放响应过大")
	}
	if len(bytes.TrimSpace(body)) == 0 {
		return nil, errEmpty
	}
	return body, nil
}

// signedSingleVideoModelRequest builds a POST to /novel/player/video_model/v1/
// carrying both the 551 Argus/Ladon envelope and the real-device V5 Medusa
// header (field 21 = 369/312). Since 2026-11-23/25 the upstream service
// requires x-medusa alongside 551 headers on this endpoint, whereas dropping
// x-medusa or using the batch player/v1 endpoint returns an empty 200 body.
func signedSingleVideoModelRequest(ctx context.Context, vid string, dev *device, now time.Time) (*http.Request, error) {
	req, _, err := signedSingleVideoModelRequestProof(ctx, vid, dev, now, false)
	return req, err
}

// signedFactorVideoModelRequest is the same single-video request with
// the factor proof in Medusa field 13 instead of F13 — the second
// signing path (factor.go, handbook §2.6). Factor only has round
// bodies for selectors divisible by 3, so _rticket is bumped (≤1024
// tries, expected ~3) until the request lands on one; everything else
// — endpoint, payload, envelope, 551 headers — is identical to the
// F13 form, which is the exact shape verified live 2026-12-11.
func signedFactorVideoModelRequest(ctx context.Context, vid string, dev *device, now time.Time) (*http.Request, int, error) {
	return signedSingleVideoModelRequestProof(ctx, vid, dev, now, true)
}

func signedSingleVideoModelRequestProof(ctx context.Context, vid string, dev *device, now time.Time, factor bool) (*http.Request, int, error) {
	prof := activeProfile()
	pb := prof.raw.Playback
	m5 := pb.MedusaV5
	payload, err := json.Marshal(map[string]any{
		"video_id": vid,
		"biz_param": map[string]any{
			"video_id_type":             0,
			"need_all_video_definition": true,
			"video_platform":            3,
		},
	})
	if err != nil {
		return nil, -1, errors.New("播放请求无效")
	}
	q := fullMobileParams(dev)
	ts := uint32(now.Unix())
	q.Set("ts", strconv.FormatUint(uint64(ts), 10))
	bh := md5.Sum(payload)
	if err := ctx.Err(); err != nil {
		return nil, -1, err
	}
	// F13 implements all 16 selectors: natural ticket, no search.
	// Factor only implements selectors divisible by 3: bump _rticket
	// until the request lands on one (the selector is a pure function
	// of query/body/ts, so this is offline and cheap).
	selector := -1
	var query string
	var qh []byte
	for n := int64(0); ; n++ {
		if n >= 1024 {
			return nil, -1, errors.New("factor selector search exhausted")
		}
		if err := ctx.Err(); err != nil {
			return nil, -1, err
		}
		q.Set("_rticket", strconv.FormatInt(now.UnixMilli()+n, 10))
		query = strings.ReplaceAll(q.Encode(), "+", "%20")
		qh = sm3([]byte(query))
		selector = int(f13RawNibble(qh, bh[:], ts))
		if !factor || selector%3 == 0 {
			break
		}
	}
	var proof []byte
	if factor {
		fp, ferr := factorProof(join(qh, bh[:], le32(ts)), ts, selector)
		if ferr != nil {
			return nil, -1, ferr
		}
		proof = fp[:]
	} else {
		proof = hashF13Profile(qh, bh[:], ts, true)
	}
	medusa := buildFullMobileMedusa(q, ts, dev, now, qh, proof)

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, pb.SingleVideoAPI+"?"+query, bytes.NewReader(payload))
	if err != nil {
		return nil, -1, errors.New("SDK 请求格式无效")
	}
	for k, v := range map[string]string{
		"Content-Type":         "application/json; charset=UTF-8",
		"Accept":               "application/json; charset=utf-8,application/x-protobuf",
		"User-Agent":           pb.PlaybackUA,
		"x-xs-from-web":        "0",
		"sdk-version":          "2",
		"passport-sdk-version": "50561",
		"x-khronos":            strconv.FormatUint(uint64(ts), 10),
		"x-ss-req-ticket":      q.Get("_rticket"),
		"x-ss-stub":            strings.ToUpper(hex.EncodeToString(bh[:])),
		"x-gorgon":             fullMobileGorgon(query, payload, ts, uint16(random32())),
		"x-helios":             heliosWithLicense(ts, random32(), m5.License),
		"x-medusa":             medusa,
		"x-argus":              playbackArgus(query, payload, ts, random32()),
		"x-ladon":              playbackLadon(ts, firstNonEmpty(q.Get("aid"), "8662"), random32()),
	} {
		req.Header.Set(k, v)
	}
	return req, selector, nil
}
