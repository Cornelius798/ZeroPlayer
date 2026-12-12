package hongguo

import (
	"context"
	"encoding/base64"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestQRLoginFlow(t *testing.T) {
	oldSite := siteClient
	t.Cleanup(func() { siteClient = oldSite })
	png := base64.StdEncoding.EncodeToString([]byte("\x89PNG\r\n\x1a\nfake"))
	polls := 0
	siteClient = &http.Client{Transport: signingTransport(func(req *http.Request) (*http.Response, error) {
		if strings.HasPrefix(req.URL.Path, "/passport/web/get_qrcode") ||
			strings.HasPrefix(req.URL.Path, "/passport/web/check_qrconnect") ||
			strings.HasPrefix(req.URL.Path, "/passport/account/info") {
			if req.URL.Query().Get("aid") != "513755" {
				t.Fatalf("missing aid: %s", req.URL)
			}
		}
		switch req.URL.Path {
		case "/passport/web/get_qrcode/":
			res := jsonResponse(`{"code":0,"data":{"token":"tok1","qrcode":"data:image/png;base64,` + png + `"}}`)
			res.Header.Add("Set-Cookie", "passport_csrf_token=csrf1; Path=/")
			return res, nil
		case "/passport/web/check_qrconnect/":
			polls++
			if req.URL.Query().Get("token") != "tok1" {
				t.Fatal("wrong token")
			}
			switch polls {
			case 1:
				return jsonResponse(`{"code":0,"data":{"status":"new"}}`), nil
			case 2:
				return jsonResponse(`{"code":0,"data":{"status":"scanned"}}`), nil
			default:
				return jsonResponse(`{"code":0,"data":{"status":"confirmed","redirect_url":"https://hongguoduanju.com/passport/web/login_callback/"}}`), nil
			}
		case "/passport/web/login_callback/":
			res := jsonResponse(`{}`)
			res.Header.Add("Set-Cookie", "sessionid=sess1; Path=/; HttpOnly")
			res.Header.Add("Set-Cookie", "sessionid_ss=sess1; Path=/; HttpOnly")
			return res, nil
		case "/passport/account/info/v2/":
			return jsonResponse(`{"code":0,"data":{"user_id":"42","nickname":"测试用户","avatar_url":"https://example.com/a.png"}}`), nil
		default:
			t.Fatalf("unexpected path %s", req.URL.Path)
			return nil, nil
		}
	})}

	qr, err := StartQRLogin(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if qr.Token != "tok1" || len(qr.ImagePNG) == 0 {
		t.Fatalf("bad qr: %+v", qr)
	}
	for i, want := range []QRState{QRWaiting, QRScanned, QRConfirmed} {
		state, account, err := qr.Poll(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		if state != want {
			t.Fatalf("poll %d state=%s want %s", i, state, want)
		}
		if want == QRConfirmed {
			if account == nil || account.UserID != "42" || account.Nickname != "测试用户" ||
				account.Cookies["sessionid"] != "sess1" {
				t.Fatalf("bad account: %+v", account)
			}
		}
	}
}

func TestQRLoginExpiredAndCancelled(t *testing.T) {
	oldSite := siteClient
	t.Cleanup(func() { siteClient = oldSite })
	status := "expired"
	siteClient = &http.Client{Transport: signingTransport(func(req *http.Request) (*http.Response, error) {
		return jsonResponse(`{"code":0,"data":{"status":"` + status + `"}}`), nil
	})}
	qr := &QRLogin{Token: "tok", client: siteClient}
	qr.client, qr.jar = newPassportClient()
	if state, _, err := qr.Poll(context.Background()); err != nil || state != QRExpired {
		t.Fatalf("state=%s err=%v", state, err)
	}
	status = "cancelled"
	if state, _, err := qr.Poll(context.Background()); err != nil || state != QRCancelled {
		t.Fatalf("state=%s err=%v", state, err)
	}
}

func TestAccountPersistence(t *testing.T) {
	dir := t.TempDir()
	if account, err := LoadAccount(dir); err != nil || account != nil {
		t.Fatalf("empty load: %v %v", account, err)
	}
	want := &Account{UserID: "42", Nickname: "n", Cookies: map[string]string{"sessionid": "s"}}
	if err := SaveAccount(dir, want); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(filepath.Join(dir, accountFile))
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("mode=%v want 0600", info.Mode().Perm())
	}
	got, err := LoadAccount(dir)
	if err != nil || got == nil || got.UserID != "42" || got.Cookies["sessionid"] != "s" {
		t.Fatalf("load: %+v %v", got, err)
	}
	if err := ClearAccount(dir); err != nil {
		t.Fatal(err)
	}
	if account, _ := LoadAccount(dir); account != nil {
		t.Fatal("account not cleared")
	}
	if !strings.HasSuffix(accountFile, ".json") {
		t.Fatal("unexpected account file name")
	}
}
