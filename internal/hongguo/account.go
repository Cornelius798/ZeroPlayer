package hongguo

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// QR-code login through the official site's web passport
// (hongguoduanju.com, aid=513755). Protocol facts verified live
// 2026-12-12: GET /passport/web/get_qrcode/ returns a token and a PNG
// data URI; /passport/web/check_qrconnect/ is polled with the token
// and reports status as a string ("new" = waiting for scan,
// "scanned", "confirmed", "cancelled", "expired"); on confirmation a
// redirect_url is followed to collect the session cookies, and
// /passport/account/info/v2/ verifies the account. No app signing is
// involved. The session is persisted as JSON (0600, atomic rename) in
// the app config dir, so portable installs keep it beside the exe.

const (
	passportBase = "https://hongguoduanju.com"
	passportUA   = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"
	accountFile  = "account.json"
)

// Account is a signed-in web-passport session.
type Account struct {
	UserID    string            `json:"user_id,omitempty"`
	Nickname  string            `json:"nickname,omitempty"`
	AvatarURL string            `json:"avatar_url,omitempty"`
	Cookies   map[string]string `json:"cookies,omitempty"`
	SavedAt   time.Time         `json:"saved_at"`
}

// QRLogin is one in-progress QR sign-in attempt.
type QRLogin struct {
	Token string
	// ImagePNG is the QR code image to show the user.
	ImagePNG []byte

	client *http.Client
	jar    http.CookieJar
}

// QRState is the poll result of a QR login attempt.
type QRState string

const (
	QRWaiting   QRState = "waiting"   // not scanned yet (upstream "new")
	QRScanned   QRState = "scanned"   // scanned, awaiting confirmation
	QRConfirmed QRState = "confirmed" // confirmed; Account is ready
	QRCancelled QRState = "cancelled"
	QRExpired   QRState = "expired"
)

func passportQuery(extra url.Values) url.Values {
	q := url.Values{
		"aid": {"513755"}, "passport_jssdk_version": {"3.4.10"},
		"passport_jssdk_type": {"normal"}, "account_sdk_source": {"web"},
		"is_from_ttaccountsdk": {"1"}, "language": {"zh"},
		"next": {passportBase + "/"},
	}
	for k, v := range extra {
		q[k] = v
	}
	return q
}

func newPassportClient() (*http.Client, http.CookieJar) {
	jar, _ := cookiejar.New(nil)
	base := *siteClient
	base.Jar = jar
	base.CheckRedirect = func(*http.Request, []*http.Request) error {
		return http.ErrUseLastResponse
	}
	return &base, jar
}

func passportRequest(ctx context.Context, client *http.Client, target string) (*http.Response, error) {
	u, err := url.Parse(target)
	if err != nil || !validPassportURL(u) {
		return nil, errors.New("扫码登录地址无效")
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", passportUA)
	req.Header.Set("Referer", passportBase+"/")
	req.Header.Set("Origin", passportBase)
	req.Header.Set("Accept", "application/json, text/javascript")
	return client.Do(req)
}

func validPassportURL(u *url.URL) bool {
	if u == nil || u.Scheme != "https" || u.User != nil || u.Fragment != "" ||
		(u.Port() != "" && u.Port() != "443") {
		return false
	}
	host := strings.ToLower(u.Hostname())
	return host == "hongguoduanju.com" || strings.HasSuffix(host, ".hongguoduanju.com")
}

func passportJSON(ctx context.Context, client *http.Client, path string, extra url.Values) (map[string]any, error) {
	target := passportBase + path + "?" + passportQuery(extra).Encode()
	res, err := passportRequest(ctx, client, target)
	if err != nil {
		return nil, fmt.Errorf("扫码登录连接失败：%w", err)
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("扫码登录服务暂不可用（HTTP %d）", res.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(res.Body, 2<<20))
	if err != nil {
		return nil, err
	}
	var root struct {
		Code    json.Number    `json:"code"`
		Message string         `json:"message"`
		Data    map[string]any `json:"data"`
	}
	if json.Unmarshal(body, &root) != nil {
		return nil, errors.New("扫码登录响应无效，请重新获取二维码")
	}
	if c := root.Code.String(); c != "" && c != "0" {
		if root.Message != "" {
			return nil, errors.New(root.Message)
		}
		return nil, errors.New("扫码登录请求未完成，请重试")
	}
	if root.Data == nil {
		return map[string]any{}, nil
	}
	return root.Data, nil
}

func passportString(data map[string]any, keys ...string) string {
	for _, k := range keys {
		switch v := data[k].(type) {
		case string:
			if strings.TrimSpace(v) != "" {
				return strings.TrimSpace(v)
			}
		case float64:
			return fmt.Sprintf("%.0f", v)
		case json.Number:
			return v.String()
		}
	}
	return ""
}

// StartQRLogin fetches a fresh QR code from the web passport.
func StartQRLogin(ctx context.Context) (*QRLogin, error) {
	client, jar := newPassportClient()
	data, err := passportJSON(ctx, client, "/passport/web/get_qrcode/", nil)
	if err != nil {
		return nil, err
	}
	token := passportString(data, "token")
	raw := passportString(data, "qrcode")
	raw = strings.TrimPrefix(raw, "data:image/png;base64,")
	png, err := base64.StdEncoding.DecodeString(raw)
	if token == "" || err != nil || len(png) == 0 || len(png) > 1<<20 {
		return nil, errors.New("二维码获取失败，请重试")
	}
	return &QRLogin{Token: token, ImagePNG: png, client: client, jar: jar}, nil
}

// Poll checks the QR login state once. On QRConfirmed the returned
// Account is verified and ready to save.
func (q *QRLogin) Poll(ctx context.Context) (QRState, *Account, error) {
	data, err := passportJSON(ctx, q.client, "/passport/web/check_qrconnect/",
		url.Values{"token": {q.Token}})
	if err != nil {
		return QRWaiting, nil, err
	}
	switch status := passportString(data, "status"); status {
	case "", "new":
		return QRWaiting, nil, nil
	case "scanned":
		return QRScanned, nil, nil
	case "cancelled", "canceled":
		return QRCancelled, nil, nil
	case "expired":
		return QRExpired, nil, nil
	case "confirmed":
		account, err := q.complete(ctx, passportString(data, "redirect_url"))
		if err != nil {
			return QRConfirmed, nil, err
		}
		return QRConfirmed, account, nil
	default:
		return QRWaiting, nil, fmt.Errorf("扫码登录状态未知：%s", status)
	}
}

func (q *QRLogin) complete(ctx context.Context, redirect string) (*Account, error) {
	if redirect != "" {
		if err := q.followRedirect(ctx, redirect); err != nil {
			return nil, err
		}
	}
	cookies := q.sessionCookies()
	if cookies["sessionid"] == "" && cookies["sessionid_ss"] == "" {
		return nil, errors.New("登录确认未完成，请重新扫码")
	}
	info, err := passportJSON(ctx, q.client, "/passport/account/info/v2/", nil)
	if err != nil {
		return nil, err
	}
	account := &Account{
		UserID:    passportString(info, "user_id", "uid", "id"),
		Nickname:  passportString(info, "nickname", "name", "screen_name"),
		AvatarURL: passportString(info, "avatar_url", "avatar"),
		Cookies:   cookies,
		SavedAt:   time.Now(),
	}
	if account.UserID == "" && account.Nickname == "" {
		return nil, errors.New("登录核验失败，请重新扫码")
	}
	return account, nil
}

func (q *QRLogin) followRedirect(ctx context.Context, redirect string) error {
	base, _ := url.Parse(passportBase + "/")
	target, err := url.Parse(redirect)
	if err != nil {
		return errors.New("登录确认跳转地址无效")
	}
	target = base.ResolveReference(target)
	for hop := 0; hop < 5; hop++ {
		res, err := passportRequest(ctx, q.client, target.String())
		if err != nil {
			return err
		}
		_, _ = io.Copy(io.Discard, io.LimitReader(res.Body, 1<<20))
		res.Body.Close()
		switch res.StatusCode {
		case http.StatusOK:
			return nil
		case 301, 302, 303, 307, 308:
			location := res.Header.Get("Location")
			next, err := url.Parse(location)
			if err != nil || location == "" {
				return errors.New("登录确认跳转地址无效")
			}
			target = target.ResolveReference(next)
		default:
			return errors.New("登录确认未完成，请重新扫码")
		}
	}
	return errors.New("登录确认跳转次数过多")
}

func (q *QRLogin) sessionCookies() map[string]string {
	u, _ := url.Parse(passportBase + "/")
	cookies := map[string]string{}
	for _, c := range q.jar.Cookies(u) {
		if c.Value != "" {
			cookies[c.Name] = c.Value
		}
	}
	return cookies
}

// SaveAccount persists the session in dir (the app config dir, which
// is beside the exe in portable mode) with 0600 permissions.
func SaveAccount(dir string, account *Account) error {
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	data, err := json.MarshalIndent(account, "", "  ")
	if err != nil {
		return err
	}
	tmp := filepath.Join(dir, accountFile+".tmp")
	if err := os.WriteFile(tmp, data, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, filepath.Join(dir, accountFile))
}

// LoadAccount reads a saved session; (nil, nil) when none exists.
func LoadAccount(dir string) (*Account, error) {
	data, err := os.ReadFile(filepath.Join(dir, accountFile))
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var account Account
	if json.Unmarshal(data, &account) != nil || len(account.Cookies) == 0 {
		return nil, nil
	}
	return &account, nil
}

// ClearAccount removes the saved session (sign out).
func ClearAccount(dir string) error {
	err := os.Remove(filepath.Join(dir, accountFile))
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	return err
}
