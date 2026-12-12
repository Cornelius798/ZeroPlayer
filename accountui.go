package main

import (
	"context"
	"time"

	"github.com/egoist/mygo/ui"

	"smovie/internal/hongguo"
)

// QR-code sign-in through the official site's web passport. The
// session lives in the config dir (beside the exe when portable);
// see internal/hongguo/account.go for the protocol.

func (a *app) loadAccount() {
	account, err := hongguo.LoadAccount(configDir())
	if err == nil {
		a.account = account
	}
}

func (a *app) startQRLogin() {
	if a.qrPolling {
		return
	}
	a.qrPolling = true
	a.qrState = "正在获取二维码…"
	a.qrImage = nil
	win := a.win
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
		defer cancel()
		qr, err := hongguo.StartQRLogin(ctx)
		if err != nil {
			win.Update(func() {
				a.qrPolling = false
				a.qrState = err.Error()
			})
			return
		}
		bmp, _ := ui.DecodeBitmap(qr.ImagePNG)
		win.Update(func() {
			a.qrImage = bmp
			a.qrState = "用红果 App 扫码登录"
		})
		for {
			select {
			case <-ctx.Done():
				win.Update(func() {
					a.qrPolling = false
					a.qrState = "二维码已过期，请重新获取"
				})
				return
			case <-time.After(1800 * time.Millisecond):
			}
			state, account, err := qr.Poll(ctx)
			if err != nil {
				continue // transient; keep polling until expiry
			}
			switch state {
			case hongguo.QRWaiting:
			case hongguo.QRScanned:
				win.Update(func() { a.qrState = "已扫码，请在手机上确认" })
			case hongguo.QRConfirmed:
				_ = hongguo.SaveAccount(configDir(), account)
				win.Update(func() {
					a.account = account
					a.qrPolling = false
					a.qrImage = nil
					a.qrState = ""
					a.pendingToast = "登录成功"
				})
				return
			case hongguo.QRCancelled:
				win.Update(func() {
					a.qrPolling = false
					a.qrImage = nil
					a.qrState = "已取消扫码"
				})
				return
			case hongguo.QRExpired:
				win.Update(func() {
					a.qrPolling = false
					a.qrImage = nil
					a.qrState = "二维码已过期，请重新获取"
				})
				return
			}
		}
	}()
}

func (a *app) signOut() {
	_ = hongguo.ClearAccount(configDir())
	a.account = nil
	a.qrState = ""
}

// accountRows is the settings-page account section.
func (a *app) accountRows(c *ui.Context) {
	if a.account != nil {
		name := a.account.Nickname
		if name == "" {
			name = "已登录"
		}
		detail := "红果账号"
		if a.account.UserID != "" {
			detail += " · ID " + a.account.UserID
		}
		settingRow(c, name, detail, func() {
			if ui.Button(c.Key("account-signout"), "退出登录").Clicked() {
				a.signOut()
				c.Toast("已退出登录")
			}
		})
		return
	}
	settingRow(c, "扫码登录", "用红果 App 扫码，登录态保存在本机", func() {
		if ui.Button(c.Key("account-qr"), "扫码登录").Disabled(a.qrPolling).Clicked() {
			a.startQRLogin()
		}
	})
	if a.qrImage != nil || a.qrState != "" {
		ui.Column(c.Key("row-qr-code")).Gap(10).Padding(14, 18).AlignItems(ui.Center).Children(func() {
			if a.qrImage != nil {
				ui.Image(c, a.qrImage).Size(220, 220).Fit(ui.Contain).Radius(10)
			}
			if a.qrState != "" {
				ui.Text(c, a.qrState).FontSize(13).TextColor(colorMuted)
			}
		})
	}
}
