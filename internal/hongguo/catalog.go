// Package hongguo reads the public Hongguo short-drama catalog and resolves
// playable episodes. It is a Go port of the relevant parts of
// hongguo-drama/src/native (GPL-3.0): catalog.js, hongguo-search.js,
// hongguo.js, app-source.js and playback-device.js.
package hongguo

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	SiteOrigin = "https://hongguoduanju.com"
	webUA      = "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/122.0.0.0 Safari/537.36"
)

var httpClient = &http.Client{Timeout: 20 * time.Second, Transport: directTransport()}

// Series is one drama in a list.
type Series struct {
	ID           string
	Title        string
	Cover        string
	Intro        string
	Tags         []string
	EpisodeCount int
	EpisodeLabel string // "全80集", "更新至12集"…
	Heat         string `json:",omitempty"` // "9667万热度", as rankings tell
}

// Category is a catalog section of the official site.
type Category struct {
	Slug  string
	Label string
}

// Categories lists the browsable video sections.
var Categories = []Category{
	{"real-drama", "真人剧"},
	{"comic-drama", "漫剧"},
	{"ai-drama", "AI 剧"},
}

// Page is one page of a list.
type Page struct {
	Items      []Series
	Page       int
	TotalPages int
	// Genres are the category's own, to narrow it to: those the site
	// lists beside a category.
	Genres []Genre `json:",omitempty"`
}

// Genre is a topic a category narrows to, as 家族 within 真人剧.
type Genre struct {
	Slug  string
	Label string
}

var genrePattern = regexp.MustCompile(`^[a-z0-9-]{1,40}$`)

// flexInt decodes a JSON number or a numeric string.
type flexInt int

func (f *flexInt) UnmarshalJSON(b []byte) error {
	s := strings.Trim(string(b), `"`)
	if s == "" || s == "null" {
		*f = 0
		return nil
	}
	n, err := strconv.Atoi(s)
	if err != nil {
		*f = 0
		return nil
	}
	*f = flexInt(n)
	return nil
}

type rawSeries struct {
	SeriesID         string   `json:"series_id"`
	SeriesName       string   `json:"series_name"`
	SeriesTitle      string   `json:"series_title"`
	SeriesCover      string   `json:"series_cover"`
	SeriesIntro      string   `json:"series_intro"`
	Tags             []string `json:"tags"`
	EpisodeCnt       flexInt  `json:"episode_cnt"`
	EpisodeRightText string   `json:"episode_right_text"`
}

func (r rawSeries) series() Series {
	title := r.SeriesName
	if title == "" {
		title = r.SeriesTitle
	}
	label := strings.TrimSpace(r.EpisodeRightText)
	if label == "" && r.EpisodeCnt > 0 {
		label = fmt.Sprintf("全%d集", r.EpisodeCnt)
	}
	tags := r.Tags
	if len(tags) > 4 {
		tags = tags[:4]
	}
	return Series{
		ID: r.SeriesID, Title: strings.TrimSpace(title), Cover: displayableCoverURL(r.SeriesCover),
		Intro: strings.TrimSpace(r.SeriesIntro), Tags: tags,
		EpisodeCount: int(r.EpisodeCnt), EpisodeLabel: label,
	}
}

var (
	seriesIDPattern = regexp.MustCompile(`^\d{6,30}$`)
	vidPattern      = regexp.MustCompile(`^\d{1,30}$`)
)

type httpStatusError struct {
	Code int
}

func (e httpStatusError) Error() string {
	return fmt.Sprintf("HTTP %d", e.Code)
}

func isHTTPNotFound(err error) bool {
	var se httpStatusError
	return errors.As(err, &se) && se.Code == http.StatusNotFound
}

func get(ctx context.Context, rawURL string, accept string) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", webUA)
	req.Header.Set("Accept", accept)
	req.Header.Set("Accept-Language", "zh-CN,zh;q=0.9")
	req.Header.Set("Referer", SiteOrigin+"/")
	client := httpClient
	if req.URL.Hostname() == siteHost {
		client = siteClient
	}
	res, err := client.Do(req)
	if err != nil {
		if errors.Is(err, context.DeadlineExceeded) || strings.Contains(err.Error(), "Timeout") {
			return nil, errors.New("连接超时，请检查网络后重试")
		}
		return nil, errors.New("网络连接失败，请稍后重试")
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		return nil, httpStatusError{Code: res.StatusCode}
	}
	return io.ReadAll(io.LimitReader(res.Body, 16<<20))
}

var routerDataPattern = regexp.MustCompile(`(?:window\.)?_ROUTER_DATA\s*=\s*\{`)

// readRouterData decodes the page's server-rendered JSON without running it.
func readRouterData(html []byte, v any) error {
	loc := routerDataPattern.FindIndex(html)
	if loc == nil {
		return errors.New("页面未返回目录数据")
	}
	return json.NewDecoder(strings.NewReader(string(html[loc[1]-1:]))).Decode(v)
}

// Browse loads a page of a catalog category.
func Browse(ctx context.Context, category string, page int) (*Page, error) {
	return BrowseGenre(ctx, category, "", page)
}

// BrowseGenre loads a page of a category narrowed to one of its genres;
// all of it for none.
func BrowseGenre(ctx context.Context, category, genre string, page int) (*Page, error) {
	if page < 1 {
		page = 1
	}
	u := SiteOrigin + "/category/" + url.PathEscape(category)
	if genre != "" {
		if !genrePattern.MatchString(genre) {
			return nil, errors.New("分类无效")
		}
		u += "/" + genre
	}
	if page > 1 {
		u += "?page=" + strconv.Itoa(page)
	}
	html, err := get(ctx, u, "text/html")
	if err != nil {
		return nil, fmt.Errorf("目录加载失败：%w", err)
	}
	var router struct {
		LoaderData map[string]json.RawMessage `json:"loaderData"`
	}
	if err := readRouterData(html, &router); err != nil {
		return nil, err
	}
	for _, raw := range router.LoaderData {
		var data struct {
			CategoryRoute struct {
				ContentType string `json:"contentType"`
			} `json:"categoryRoute"`
			RecommendList []rawSeries `json:"recommendList"`
			Pagination    struct {
				PageNum    int `json:"pageNum"`
				TotalPages int `json:"totalPages"`
			} `json:"pagination"`
			SelectorList []struct {
				Items []struct {
					ID   string `json:"selector_item_id"`
					Name string `json:"show_name"`
				} `json:"items"`
			} `json:"selectorList"`
		}
		if json.Unmarshal(raw, &data) != nil || data.CategoryRoute.ContentType != category {
			continue
		}
		out := &Page{Page: page, TotalPages: data.Pagination.TotalPages}
		for _, row := range data.SelectorList {
			for _, it := range row.Items {
				if name := strings.TrimSpace(it.Name); genrePattern.MatchString(it.ID) && name != "" {
					out.Genres = append(out.Genres, Genre{Slug: it.ID, Label: name})
				}
			}
		}
		seen := map[string]bool{}
		for _, r := range data.RecommendList {
			s := r.series()
			if !seriesIDPattern.MatchString(s.ID) || s.Title == "" || seen[s.ID] {
				continue
			}
			seen[s.ID] = true
			out.Items = append(out.Items, s)
		}
		return out, nil
	}
	return nil, errors.New("来源目录暂不可用")
}

// Search queries the official app's signed search API, falling back to the
// public website search. The website /api/search/result is now rejected by
// the site's WAF (HTTP 444, X-TT-System-Error: 3) for unsigned requests, so
// the signed app search is the primary path.
func Search(ctx context.Context, keyword string, page int) (*Page, error) {
	keyword = strings.TrimSpace(keyword)
	if keyword == "" {
		return nil, errors.New("请输入搜索词")
	}
	if page < 1 {
		page = 1
	}
	p, appErr := searchViaApp(ctx, keyword, page)
	if appErr == nil {
		return p, nil
	}
	p, siteErr := searchViaSite(ctx, keyword, page)
	if siteErr == nil {
		return p, nil
	}
	return nil, appErr
}

// searchCursor is the app search pagination state for one keyword: the
// next page must be requested with the previous response's next_offset
// plus its search_id/passback, or the service reshuffles the top
// results instead of paging (verified live 2026-12-11: offset alone
// repeats page 1; with the cursor pages are disjoint). The first page
// returns fewer than count items and next_offset=6, so deriving
// offset=(page-1)*20 both skips results and repeats them.
type searchCursor struct {
	nextOffset int
	searchID   string
	passback   string
	expires    time.Time
}

var (
	searchCursorMu sync.Mutex
	searchCursors  = map[string]searchCursor{}
)

func searchCursorKey(keyword string, page int) string {
	return keyword + "\x00" + strconv.Itoa(page)
}

func loadSearchCursor(keyword string, page int) (searchCursor, bool) {
	searchCursorMu.Lock()
	defer searchCursorMu.Unlock()
	c, ok := searchCursors[searchCursorKey(keyword, page)]
	if !ok || time.Now().After(c.expires) {
		return searchCursor{}, false
	}
	return c, true
}

func storeSearchCursor(keyword string, page int, c searchCursor) {
	searchCursorMu.Lock()
	defer searchCursorMu.Unlock()
	if len(searchCursors) > 64 {
		now := time.Now()
		for k, v := range searchCursors {
			if now.After(v.expires) {
				delete(searchCursors, k)
			}
		}
	}
	c.expires = time.Now().Add(10 * time.Minute)
	searchCursors[searchCursorKey(keyword, page)] = c
}

// searchViaApp queries the signed app search API
// (/reading/bookapi/search/tab/v), following the response cursor
// (next_offset + search_id + passback) from page to page. Only the
// 综合 tab (tab_type 11) carries drama results; the other tabs
// (漫剧/社区/影视/小说/用户/听书） and the non-drama cells inside it
// (show_type 462/572/612: series headers, posts, other versions) have
// no video_data and are skipped. Jumping straight to a later page
// without a cached cursor walks the chain from page 1.
func searchViaApp(ctx context.Context, keyword string, page int) (*Page, error) {
	if page == 1 {
		return fetchAppSearchPage(ctx, keyword, 1, searchCursor{})
	}
	if cursor, ok := loadSearchCursor(keyword, page); ok {
		return fetchAppSearchPage(ctx, keyword, page, cursor)
	}
	var cursor searchCursor
	for p := 1; p < page; p++ {
		if _, err := fetchAppSearchPage(ctx, keyword, p, cursor); err != nil {
			return nil, err
		}
		next, ok := loadSearchCursor(keyword, p+1)
		if !ok {
			break
		}
		cursor = next
	}
	return fetchAppSearchPage(ctx, keyword, page, cursor)
}

func fetchAppSearchPage(ctx context.Context, keyword string, page int, cursor searchCursor) (*Page, error) {
	params := url.Values{}
	params.Set("query", keyword)
	params.Set("count", "20")
	params.Set("tab_type", "11")
	params.Set("bookshelf_search_plan", "4")
	params.Set("use_correct", "true")
	params.Set("user_is_login", "0")
	params.Set("offset", strconv.Itoa(cursor.nextOffset))
	if cursor.searchID != "" {
		params.Set("search_id", cursor.searchID)
	}
	if cursor.passback != "" {
		params.Set("passback", cursor.passback)
	}
	body, err := signedGetJSON(ctx, appAPIBase+"/reading/bookapi/search/tab/v", params)
	if err != nil {
		return nil, fmt.Errorf("App 搜索失败：%w", err)
	}
	var payload struct {
		Code flexString `json:"code"`
		Tabs []struct {
			TabType    int    `json:"tab_type"`
			HasMore    bool   `json:"has_more"`
			NextOffset int    `json:"next_offset"`
			SearchID   string `json:"search_id"`
			Passback   string `json:"passback"`
			Data       []struct {
				BookID    string `json:"book_id"`
				VideoData []struct {
					SeriesID string  `json:"series_id"`
					Title    string  `json:"title"`
					Cover    string  `json:"cover"`
					EpCnt    flexInt `json:"episode_cnt"`
				} `json:"video_data"`
			} `json:"data"`
		} `json:"search_tabs"`
	}
	if err := json.Unmarshal(body, &payload); err != nil {
		return nil, errors.New("App 搜索返回异常数据")
	}
	if payload.Code != "" && payload.Code != "0" {
		return nil, fmt.Errorf("App 搜索返回错误码 %s", payload.Code)
	}
	out := &Page{Page: page, TotalPages: page}
	seen := map[string]bool{}
	for _, tab := range payload.Tabs {
		if tab.TabType != 11 {
			continue
		}
		if tab.HasMore {
			out.TotalPages = page + 1
			storeSearchCursor(keyword, page+1, searchCursor{
				nextOffset: tab.NextOffset, searchID: tab.SearchID, passback: tab.Passback,
			})
		}
		for _, item := range tab.Data {
			if len(item.VideoData) == 0 {
				continue
			}
			vd := item.VideoData[0]
			id := strings.TrimSpace(vd.SeriesID)
			if id == "" {
				id = strings.TrimSpace(item.BookID)
			}
			r := rawSeries{
				SeriesID:    id,
				SeriesTitle: vd.Title,
				SeriesCover: vd.Cover,
				EpisodeCnt:  vd.EpCnt,
			}
			s := r.series()
			if !seriesIDPattern.MatchString(s.ID) || s.Title == "" || seen[s.ID] {
				continue
			}
			seen[s.ID] = true
			out.Items = append(out.Items, s)
		}
	}
	return out, nil
}

// ParseSiteSearch parses the official site's /api/search/result JSON
// into a Page. It is exported so the WebView2 fallback (which fetches
// the same JSON through a real browser, since the site WAF rejects
// bare-HTTP clients) can share the parsing.
func ParseSiteSearch(body []byte, page int) (*Page, error) {
	var payload struct {
		SearchList []struct {
			Keyword   string          `json:"keyword"`
			Name      string          `json:"name"`
			VideoData json.RawMessage `json:"video_data"`
		} `json:"searchList"`
		TotalPages int  `json:"totalPages"`
		HasMore    bool `json:"hasMore"`
	}
	if err := json.Unmarshal(body, &payload); err != nil {
		return nil, errors.New("搜索返回异常数据")
	}
	out := &Page{Page: page, TotalPages: payload.TotalPages}
	if payload.HasMore && out.TotalPages <= page {
		out.TotalPages = page + 1
	}
	seen := map[string]bool{}
	for _, item := range payload.SearchList {
		var r rawSeries
		_ = json.Unmarshal(item.VideoData, &r)
		if r.SeriesID == "" {
			r.SeriesID = item.Keyword
		}
		if r.SeriesName == "" && r.SeriesTitle == "" {
			r.SeriesName = item.Name
		}
		s := r.series()
		if !seriesIDPattern.MatchString(s.ID) || s.Title == "" || seen[s.ID] {
			continue
		}
		seen[s.ID] = true
		out.Items = append(out.Items, s)
	}
	return out, nil
}

// SearchViaApp queries only the signed app search API
// (/reading/bookapi/search/tab/v), without the website fallback.
// The app layer uses it when it drives the source choice itself
// (app first, WebView2 site search as fallback, or vice versa).
func SearchViaApp(ctx context.Context, keyword string, page int) (*Page, error) {
	keyword = strings.TrimSpace(keyword)
	if keyword == "" {
		return nil, errors.New("请输入搜索词")
	}
	if page < 1 {
		page = 1
	}
	return searchViaApp(ctx, keyword, page)
}

// searchViaSite queries the official site's search API. Kept as a fallback;
// the site WAF currently rejects it (HTTP 444) for unsigned requests.
func searchViaSite(ctx context.Context, keyword string, page int) (*Page, error) {
	q := url.Values{"aid": {"8662"}, "query": {keyword}, "page": {strconv.Itoa(page)}}
	body, err := get(ctx, SiteOrigin+"/api/search/result?"+q.Encode(), "application/json, text/plain, */*")
	if err != nil {
		return nil, fmt.Errorf("搜索失败：%w", err)
	}
	return ParseSiteSearch(body, page)
}

// Detail is a series with its episodes, in order.
type Detail struct {
	Series
	VIDs []string
	// AlbumID is the collection the series is a season of, when it is.
	AlbumID string
}

const (
	videoDetailPath             = "/novel/player/video_detail/v1/"
	multiVideoDetailPreloadPath = "/novel/player/multi_video_detail/preload/v1"
)

// ErrNotReleased indicates the upstream service recognizes the series ID but
// reports zero episodes (an upcoming or unreleased season/drama).
var ErrNotReleased = errors.New("该剧暂未上线，暂无可播放分集")

// Episodes loads a series' full episode list. The official website truncated
// vid_list to preview episodes and replaced numeric IDs with obfuscated v1_
// tokens, so this prefers signed App detail endpoints (built-in signed
// video_detail/v1 and multi_video_detail/preload/v1) and keeps the public
// website as a last-resort fallback.
func Episodes(ctx context.Context, seriesID string) (*Detail, error) {
	if !seriesIDPattern.MatchString(seriesID) {
		return nil, errors.New("剧集编号无效")
	}
	var lastErr error
	if d, err := episodesViaAppVideoDetail(ctx, seriesID); err == nil {
		rememberSeriesVIDs(seriesID, d.VIDs)
		return d, nil
	} else {
		if errors.Is(err, ErrNotReleased) {
			return nil, ErrNotReleased
		}
		if ctx.Err() != nil {
			return nil, fmt.Errorf("获取分集失败：%w", ctx.Err())
		}
		lastErr = err
	}
	if d, err := episodesViaAppPreload(ctx, seriesID); err == nil {
		rememberSeriesVIDs(seriesID, d.VIDs)
		return d, nil
	} else {
		if errors.Is(err, ErrNotReleased) {
			return nil, ErrNotReleased
		}
		if ctx.Err() != nil {
			return nil, fmt.Errorf("获取分集失败：%w", ctx.Err())
		}
		lastErr = err
	}
	for _, u := range []string{
		SiteOrigin + "/player/" + seriesID,
		SiteOrigin + "/detail?series_id=" + seriesID,
	} {
		d, err := episodesFrom(ctx, u, seriesID)
		if err == nil {
			rememberSeriesVIDs(seriesID, d.VIDs)
			return d, nil
		}
		if ctx.Err() != nil {
			return nil, fmt.Errorf("获取分集失败：%w", ctx.Err())
		}
		lastErr = err
	}
	return nil, fmt.Errorf("获取分集失败：%w", lastErr)
}

type appSeriesEpisode struct {
	VID      flexString `json:"vid"`
	VideoID  flexString `json:"video_id"`
	ItemID   flexString `json:"item_id"`
	VIDIndex flexInt    `json:"vid_index"`
	Index    flexInt    `json:"index"`
}

func (e appSeriesEpisode) id() string {
	for _, cand := range []flexString{e.VID, e.VideoID, e.ItemID} {
		if s := strings.TrimSpace(string(cand)); s != "" {
			return s
		}
	}
	return ""
}

func (e appSeriesEpisode) order() int {
	if e.VIDIndex != 0 {
		return int(e.VIDIndex)
	}
	return int(e.Index)
}

type appSeriesVideoData struct {
	SeriesIDStr flexString         `json:"series_id_str"`
	SeriesID    flexString         `json:"series_id"`
	Title       string             `json:"series_title"`
	Name        string             `json:"series_name"`
	Intro       string             `json:"series_intro"`
	Cover       string             `json:"series_cover"`
	Episodes    flexInt            `json:"episode_cnt"`
	RightText   string             `json:"episode_right_text"`
	AlbumID     flexString         `json:"related_album_id"`
	VideoList   []appSeriesEpisode `json:"video_list"`
}

func episodesViaAppVideoDetail(ctx context.Context, seriesID string) (*Detail, error) {
	payload, _ := json.Marshal(map[string]any{
		"series_id": seriesID,
		"biz_param": map[string]any{
			"caller_scene":              "single_col",
			"detail_page_version":       0,
			"from_video_id":             "",
			"need_all_video_definition": false,
			"need_mp4_align":            false,
			"source":                    4,
			"video_id_type":             1,
		},
	})
	api := activeProfile().raw.Playback.AppAPIBase + videoDetailPath
	body, err := signedJSON(ctx, api, payload)
	if err != nil {
		return nil, err
	}
	var res struct {
		Code flexString `json:"code"`
		Data struct {
			VideoData appSeriesVideoData `json:"video_data"`
		} `json:"data"`
	}
	dec := json.NewDecoder(strings.NewReader(string(body)))
	dec.UseNumber()
	if err := dec.Decode(&res); err != nil || (res.Code != "" && res.Code != "0") {
		return nil, errors.New("剧集详情接口响应无效")
	}
	return parseAppSeriesVideoData(seriesID, res.Data.VideoData)
}

func episodesViaAppPreload(ctx context.Context, seriesID string) (*Detail, error) {
	payload, _ := json.Marshal(map[string]any{
		"biz_param": map[string]any{
			"detail_page_version": 0, "disable_digg_stat": false, "need_all_video_definition": false,
			"need_mp4_align": false, "screen_width_px": "900", "source": 7, "use_os_player": false, "use_server_dns": false,
		},
		"dr_scene": "preload", "series_id": seriesID,
	})
	api := activeProfile().raw.Playback.AppAPIBase + multiVideoDetailPreloadPath
	body, err := signedJSON(ctx, api, payload)
	if err != nil {
		return nil, err
	}
	var res struct {
		Code flexString `json:"code"`
		Data map[string]struct {
			VideoData appSeriesVideoData `json:"video_data"`
		} `json:"data"`
	}
	dec := json.NewDecoder(strings.NewReader(string(body)))
	dec.UseNumber()
	if err := dec.Decode(&res); err != nil || (res.Code != "" && res.Code != "0") {
		return nil, errors.New("剧集预加载接口响应无效")
	}
	entry, ok := res.Data[seriesID]
	if !ok {
		return nil, errors.New("剧集预加载接口未返回该剧集")
	}
	return parseAppSeriesVideoData(seriesID, entry.VideoData)
}

func parseAppSeriesVideoData(seriesID string, v appSeriesVideoData) (*Detail, error) {
	gotID := strings.TrimSpace(string(v.SeriesIDStr))
	if gotID == "" {
		gotID = strings.TrimSpace(string(v.SeriesID))
	}
	if gotID != "" && gotID != seriesID {
		return nil, errors.New("剧集详情接口返回了其他剧集")
	}
	if len(v.VideoList) == 0 {
		if int(v.Episodes) == 0 && (strings.TrimSpace(v.Title) != "" || strings.TrimSpace(v.Name) != "") {
			return nil, ErrNotReleased
		}
		return nil, errors.New("剧集详情接口未返回分集")
	}
	type indexedEp struct {
		id    string
		order int
		pos   int
	}
	items := make([]indexedEp, 0, len(v.VideoList))
	hasOrder := false
	for i, ep := range v.VideoList {
		id := ep.id()
		if !vidPattern.MatchString(id) {
			continue
		}
		ord := ep.order()
		if ord != 0 {
			hasOrder = true
		}
		items = append(items, indexedEp{id: id, order: ord, pos: i})
	}
	if len(items) == 0 {
		return nil, errors.New("分集数据异常")
	}
	if hasOrder {
		sort.SliceStable(items, func(i, j int) bool {
			if items[i].order != items[j].order {
				return items[i].order < items[j].order
			}
			return items[i].pos < items[j].pos
		})
	}
	vids := make([]string, 0, len(items))
	seen := make(map[string]bool, len(items))
	for _, it := range items {
		if seen[it.id] {
			continue
		}
		seen[it.id] = true
		vids = append(vids, it.id)
	}
	title := strings.TrimSpace(v.Title)
	if title == "" {
		title = strings.TrimSpace(v.Name)
	}
	epCount := int(v.Episodes)
	if epCount < len(vids) {
		epCount = len(vids)
	}
	label := strings.TrimSpace(v.RightText)
	if label == "" && epCount > 0 {
		label = fmt.Sprintf("全%d集", epCount)
	}
	albumID := strings.TrimSpace(string(v.AlbumID))
	if !seriesIDPattern.MatchString(albumID) || albumID == "0" {
		albumID = ""
	}
	return &Detail{
		Series: Series{
			ID:           seriesID,
			Title:        title,
			Cover:        safeCoverURL(v.Cover),
			Intro:        strings.TrimSpace(v.Intro),
			EpisodeCount: epCount,
			EpisodeLabel: label,
		},
		VIDs:    vids,
		AlbumID: albumID,
	}, nil
}

// heicSuffix matches a ".heic" format suffix at the end of a URL path or
// just before a query/fragment.
var heicSuffix = regexp.MustCompile(`(?i)\.heic(?:[?#]|$)`)

// displayableCoverURL rewrites a cover URL to one Chromium can show.
// The app returns HEIC covers on ByteDance image hosts, which Chromium
// cannot decode. ByteDance's image service serves the same picture as JPEG
// on the unsigned p3-novel host with a generic shrink template, so rewrite
// fqnovelpic/byteimg HEIC covers to that JPEG variant instead of blanking
// them. Other hosts' HEIC files cannot be converted this way; drop them.
// Ported from the Electron project's appCover (hongguo-app-search.js).
func displayableCoverURL(raw string) string {
	u := imageURL(raw)
	if u == "" || !heicSuffix.MatchString(u) {
		return u
	}
	parsed, err := url.Parse(u)
	if err != nil {
		return ""
	}
	host := strings.ToLower(parsed.Hostname())
	if !strings.HasSuffix(host, "fqnovelpic.com") && !strings.HasSuffix(host, "byteimg.com") {
		return ""
	}
	if strings.HasPrefix(parsed.Path, "/novel-pic/") && strings.Contains(parsed.Path, "~") {
		base := strings.SplitN(parsed.Path, "~", 2)[0]
		return "https://p3-novel.byteimg.com" + base + "~tplv-shrink:640:0.jpeg"
	}
	// Best effort for other ByteDance paths: swap the extension in place.
	// Signed URLs reject this (the signature covers the path), so the
	// novel-pic branch above is the one that actually works; this only
	// helps unsigned variants.
	if loc := heicSuffix.FindStringIndex(u); loc != nil {
		return u[:loc[0]] + ".jpeg" + u[loc[0]+5:]
	}
	return ""
}

// safeCoverURL keeps a cover URL when it is a plain https image, dropping
// HEIC covers the image pipeline cannot show.
func safeCoverURL(raw string) string {
	return displayableCoverURL(raw)
}

func episodesFrom(ctx context.Context, u, seriesID string) (*Detail, error) {
	html, err := get(ctx, u, "text/html")
	if err != nil {
		return nil, err
	}
	var router struct {
		LoaderData map[string]json.RawMessage `json:"loaderData"`
	}
	if err := readRouterData(html, &router); err != nil {
		return nil, err
	}
	for _, key := range []string{"player_(series_id)/page", "player_(series_id)/(vid)/page", "detail_page"} {
		raw, ok := router.LoaderData[key]
		if !ok {
			continue
		}
		var data struct {
			SeriesDetail struct {
				rawSeries
				AccessibleEpisodeCnt flexInt           `json:"accessible_episode_cnt"`
				VIDList              []json.RawMessage `json:"vid_list"`
				SeasonInfo           struct {
					GroupID flexString `json:"series_group_id"`
				} `json:"season_info"`
			} `json:"seriesDetail"`
		}
		if json.Unmarshal(raw, &data) != nil {
			continue
		}
		sd := data.SeriesDetail
		if sd.SeriesID != seriesID || len(sd.VIDList) == 0 {
			continue
		}
		d := &Detail{Series: sd.series(), AlbumID: string(sd.SeasonInfo.GroupID)}
		if !seriesIDPattern.MatchString(d.AlbumID) {
			d.AlbumID = ""
		}
		for _, v := range sd.VIDList {
			vid := strings.Trim(string(v), `"`)
			if !vidPattern.MatchString(vid) {
				if strings.HasPrefix(vid, "v1_") {
					return nil, errors.New("官网分集编号已混淆")
				}
				return nil, errors.New("分集数据异常")
			}
			d.VIDs = append(d.VIDs, vid)
		}
		if sd.AccessibleEpisodeCnt > 0 && int(sd.EpisodeCnt) > len(d.VIDs) && len(d.VIDs) <= int(sd.AccessibleEpisodeCnt) {
			return nil, errors.New("官网仅返回试看分集")
		}
		if d.EpisodeCount == 0 {
			d.EpisodeCount = len(d.VIDs)
		}
		return d, nil
	}
	return nil, errors.New("页面未找到分集数据")
}

func cleanURL(s string) string {
	r := strings.NewReplacer(`/`, "/", `\/`, "/", `&`, "&", "&amp;", "&")
	return r.Replace(strings.TrimSpace(s))
}

// FetchImage downloads a cover image.
func FetchImage(ctx context.Context, rawURL string) ([]byte, error) {
	return get(ctx, rawURL, "image/webp,image/jpeg,image/png,*/*")
}
