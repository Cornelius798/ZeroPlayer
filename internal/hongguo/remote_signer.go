// Optional remote signing service (compatible with the openhongguo-signer
// POST /feature-hash protocol). When configured, smovie's own signing
// (sign.go) asks this service for the V5 signature headers instead of
// computing them locally; when empty, the built-in pure Go signing is used.
// This is smovie's own feature — it does not depend on the openhongguo SDK.
package hongguo

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync"
)

// SignerConfig holds optional openhongguo-signer endpoint settings.
type SignerConfig struct {
	URL   string
	Token string
}

var (
	signerMu    sync.Mutex
	signerURL   string
	signerToken string
)

// SetSignerConfig configures an optional external openhongguo-signer service
// (compatible with POST /feature-hash). Passing an empty URL disables remote
// signing and reverts to built-in pure Go signing.
func SetSignerConfig(rawURL, token string) error {
	trimmed := strings.TrimRight(strings.TrimSpace(rawURL), "/")
	if trimmed != "" {
		if err := validateSignerURL(trimmed); err != nil {
			return err
		}
	}
	signerMu.Lock()
	signerURL = trimmed
	signerToken = strings.TrimSpace(token)
	signerMu.Unlock()
	return nil
}

// CurrentSignerConfig returns the active remote signer settings.
func CurrentSignerConfig() SignerConfig {
	signerMu.Lock()
	defer signerMu.Unlock()
	return SignerConfig{URL: signerURL, Token: signerToken}
}

func validateSignerURL(raw string) error {
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" || u.User != nil || u.Fragment != "" {
		return errors.New("签名服务地址格式无效")
	}
	if u.Scheme == "https" {
		return nil
	}
	if u.Scheme == "http" && isLoopbackHost(u.Hostname()) {
		return nil
	}
	return errors.New("远程签名服务必须使用 HTTPS（本机地址除外）")
}

var remoteSignatureHeaders = []string{"x-gorgon", "x-medusa", "x-helios", "x-khronos", "x-argus", "x-ladon"}

func applyRemoteSigner(ctx context.Context, req *http.Request, body []byte) error {
	cfg := CurrentSignerConfig()
	if cfg.URL == "" || req == nil {
		return nil
	}
	var payload bytes.Buffer
	enc := json.NewEncoder(&payload)
	enc.SetEscapeHTML(false)
	in := map[string]string{"url": req.URL.String()}
	if len(body) > 0 {
		in["body_hex"] = hex.EncodeToString(body)
	}
	if err := enc.Encode(in); err != nil {
		return err
	}
	sreq, err := http.NewRequestWithContext(ctx, http.MethodPost, cfg.URL+"/feature-hash", &payload)
	if err != nil {
		return fmt.Errorf("签名服务请求无效：%w", err)
	}
	sreq.Header.Set("Content-Type", "application/json")
	sreq.Header.Set("Accept-Encoding", "identity")
	if cfg.Token != "" {
		sreq.Header.Set("X-Signer-Token", cfg.Token)
	}
	res, err := httpClient.Do(sreq)
	if err != nil {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		return fmt.Errorf("签名服务不可用：%w", err)
	}
	defer res.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(res.Body, 1<<20))
	if err != nil {
		return fmt.Errorf("读取签名服务响应失败：%w", err)
	}
	if res.StatusCode != http.StatusOK {
		var e struct {
			Error string `json:"error"`
		}
		_ = json.Unmarshal(raw, &e)
		if e.Error != "" {
			return fmt.Errorf("签名服务返回错误：%s", e.Error)
		}
		return fmt.Errorf("签名服务返回 HTTP %d", res.StatusCode)
	}
	var out struct {
		Headers map[string]string `json:"headers"`
	}
	if err := json.Unmarshal(raw, &out); err != nil {
		return errors.New("签名服务响应格式无效")
	}
	got := make(map[string]string, len(out.Headers))
	for k, v := range out.Headers {
		got[strings.ToLower(k)] = v
	}
	if got["x-medusa"] == "" {
		return errors.New("签名服务未返回有效签名")
	}
	for _, h := range remoteSignatureHeaders {
		req.Header.Del(h)
	}
	for _, h := range remoteSignatureHeaders {
		if v := got[h]; v != "" {
			req.Header.Set(h, v)
		}
	}
	return nil
}
