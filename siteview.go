package main

import (
	"context"
	"fmt"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/egoist/mygo"

	"smovie/internal/hongguo"
)

// ensureSiteView creates the hidden WebView2 for the official site on
// first use and loads the site's homepage, so its fetch() calls run
// same-origin in a real browser, which the site WAF accepts. It is
// lazy: nothing is created (no extra process or traffic) until the site
// search fallback is actually needed. The view places the 1x1 web view
// once it exists.
func (a *app) ensureSiteView(ctx context.Context) error {
	a.siteViewMu.Lock()
	if a.siteViewOK {
		a.siteViewMu.Unlock()
		return nil
	}
	if a.siteView == nil {
		if a.win == nil {
			a.siteViewMu.Unlock()
			return fmt.Errorf("窗口未就绪")
		}
		v, err := a.win.NewWebView(mygo.WebViewOptions{
			URL: hongguo.SiteOrigin + "/",
		})
		if err != nil {
			a.siteViewMu.Unlock()
			return fmt.Errorf("创建官网视图失败：%w", err)
		}
		a.siteView = v
		a.win.Invalidate()
	}
	v := a.siteView
	a.siteViewMu.Unlock()

	page := v.Page()
	if page == nil {
		return fmt.Errorf("官网视图没有页面")
	}
	// Wait for the homepage to load, so the origin is the site's and
	// fetch() runs same-origin. The page is a client-side shell, so
	// "interactive" is enough to fetch.
	deadline := time.Now().Add(20 * time.Second)
	for {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		state, err := page.EvalContext(ctx, `document.readyState`)
		if err == nil {
			if s, ok := state.(string); ok && (s == "interactive" || s == "complete") {
				a.siteViewMu.Lock()
				a.siteViewOK = true
				a.siteViewMu.Unlock()
				return nil
			}
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("官网首页加载超时")
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(200 * time.Millisecond):
		}
	}
}

// searchSiteViaWebView queries the official site's search API through
// the hidden WebView2, which the site WAF accepts because it is a real
// browser. It returns the same Page shape as the app search.
func (a *app) searchSiteViaWebView(ctx context.Context, keyword string, page int) (*hongguo.Page, error) {
	keyword = strings.TrimSpace(keyword)
	if keyword == "" {
		return nil, fmt.Errorf("请输入搜索词")
	}
	if page < 1 {
		page = 1
	}
	if err := a.ensureSiteView(ctx); err != nil {
		return nil, err
	}
	pg := a.siteView.Page()
	if pg == nil {
		return nil, fmt.Errorf("官网视图没有页面")
	}
	q := url.Values{"aid": {"8662"}, "query": {keyword}, "page": {strconv.Itoa(page)}}
	// Eval runs as the body of an async function, so await works and
	// return produces the value. The fetch is same-origin (the view
	// loaded the site's homepage), so no CORS issue, and it carries a
	// real browser's fingerprint, so the WAF accepts it.
	js := fmt.Sprintf(`const r = await fetch('/api/search/result?%s', {headers: {'Accept': 'application/json, text/plain, */*'}}); if (!r.ok) throw new Error('HTTP ' + r.status); return await r.text();`, q.Encode())
	v, err := pg.EvalContext(ctx, js)
	if err != nil {
		return nil, fmt.Errorf("官网搜索失败：%w", err)
	}
	text, ok := v.(string)
	if !ok || text == "" {
		return nil, fmt.Errorf("官网搜索返回为空")
	}
	return hongguo.ParseSiteSearch([]byte(text), page)
}

// searchSeries runs a search through the source the settings pick first,
// falling back to the other source when the first fails. onFallback, when
// given, is called the moment the first source fails, so the UI can say
// in the results area that the search is switching sources; the note is
// cleared when results arrive. The app search is the default; the site
// search goes through the hidden WebView2.
func (a *app) searchSeries(ctx context.Context, keyword string, page int, onFallback func(note string)) (*hongguo.Page, error) {
	if a.searchSource == searchSourceSite {
		if p, err := a.searchSiteViaWebView(ctx, keyword, page); err == nil {
			return p, nil
		}
		if onFallback != nil {
			onFallback("官网搜索失败，切换到 App 搜索")
		}
		return hongguo.SearchViaApp(ctx, keyword, page)
	}
	if p, err := hongguo.SearchViaApp(ctx, keyword, page); err == nil {
		return p, nil
	}
	if onFallback != nil {
		onFallback("App 搜索失败，切换到官网搜索")
	}
	return a.searchSiteViaWebView(ctx, keyword, page)
}
