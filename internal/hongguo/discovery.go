// Hot search and autocomplete, served by smovie's own signed GET requests.
//
// The request signing uses smovie's own signedAPIRequest (legacy V5 flavour,
// the same flavour the upstream SDK's SignGET produces); only the
// endpoint-specific query parameters and the response parsers
// (parseHotSearch / parseSuggest) are ported from the upstream openhongguo
// SDK (github.com/beilunyang/openhongguo, Apache License 2.0), together with
// the small model types they fill, so the fork no longer depends on that
// SDK. The SDK's HotSearch and Suggest called the same two App API
// endpoints with the same parameters.
package hongguo

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	// planAPI is the search-page (hot search) endpoint (SDK PathPlan).
	planAPI = appAPIBase + "/reading/bookapi/plan/v1/"
	// suggestAPI is the autocomplete endpoint (SDK PathSuggest).
	suggestAPI = appAPIBase + "/reading/bookapi/search/suggest/v1/"

	searchSourceHome = "1"
	searchTabName    = "feed"
)

// HotQuery is a trending search term or drama surfaced by the HotSearch API.
type HotQuery struct {
	Title    string
	SeriesID string // optional; present for trending drama items
	Score    string // e.g. "355万热搜值"
}

// ContentType is the server's content kind (1 for short drama, 1004 for
// comic drama, …); carried through from the SDK's model.
type ContentType int

// Suggestion is one autocomplete row.
type Suggestion struct {
	Text    string `json:"text"`
	Keyword string `json:"keyword,omitempty"`
	// Kind is the server's row type, passed through as-is.
	Kind int `json:"kind,omitempty"`
}

// hotSearchResult is the pre-query search page: a "guess what you want" row
// plus the hot boards below it.
type hotSearchResult struct {
	Guesses []HotItem  `json:"guesses,omitempty"`
	Boards  []HotBoard `json:"boards,omitempty"`
}

// HotBoard is one hot board. Drama boards (short-drama hot search, comic
// hot search, new-drama board) fill Items; the hot-topic board fills Topics.
type HotBoard struct {
	Name   string     `json:"name"`
	Items  []HotItem  `json:"items,omitempty"`
	Topics []HotTopic `json:"topics,omitempty"`
}

// HotItem is one drama on a hot board, in board order.
type HotItem struct {
	// Position is the rank on the board, starting at 1.
	Position       int         `json:"position"`
	SeriesID       string      `json:"series_id"`
	Title          string      `json:"title"`
	CoverURL       string      `json:"cover_url,omitempty"`
	CoverExpiresAt time.Time   `json:"cover_expires_at,omitempty"`
	EpisodeCount   int         `json:"episode_count,omitempty"`
	ContentType    ContentType `json:"content_type,omitempty"`
	// SearchScore is the board's own value ("355万热搜值", sometimes with
	// "·第1季"); Heat is the drama's total heat ("4102万热度").
	SearchScore string `json:"search_score,omitempty"`
	Heat        string `json:"heat,omitempty"`
	// Tag is a corner label, e.g. new drama.
	Tag string `json:"tag,omitempty"`
}

// HotTopic is one item on the hot-topic board. Query is the search it opens.
type HotTopic struct {
	ID    string `json:"id"`
	Title string `json:"title"`
	Query string `json:"query,omitempty"`
	Heat  string `json:"heat,omitempty"`
}

// HotSearch loads trending search queries from the App API.
func HotSearch(ctx context.Context) ([]HotQuery, error) {
	params := url.Values{}
	params.Set("user_is_login", "0")
	params.Set("bookstore_tab", "16")
	params.Set("bookstore_tab_type", "16")
	params.Set("scene", "10")
	params.Set("limit", "0")
	params.Set("tab_name", searchTabName)
	params.Set("from", "search_input_page")
	params.Set("query_history_removed", "false")
	params.Set("offset", "0")
	params.Set("search_middle_page_version", "4")
	params.Set("search_source", searchSourceHome)
	params.Set("new_search_middle_page", "true")
	params.Set("hot_word_exchange", "false")
	body, err := signedGetJSON(ctx, planAPI, params)
	if err != nil {
		return nil, err
	}
	hs, err := parseHotSearch(body)
	if err != nil {
		return nil, err
	}
	if hs == nil {
		return nil, nil
	}
	var out []HotQuery
	seen := map[string]bool{}
	add := func(title, id, score string) {
		t := strings.TrimSpace(title)
		if t == "" || seen[t] {
			return
		}
		seen[t] = true
		out = append(out, HotQuery{Title: t, SeriesID: id, Score: strings.TrimSpace(score)})
	}
	for _, g := range hs.Guesses {
		add(g.Title, g.SeriesID, g.SearchScore)
	}
	for _, b := range hs.Boards {
		for _, it := range b.Items {
			add(it.Title, it.SeriesID, it.SearchScore)
		}
	}
	return out, nil
}

// Suggest returns search autocomplete terms for prefix.
func Suggest(ctx context.Context, prefix string) ([]string, error) {
	prefix = strings.TrimSpace(prefix)
	if prefix == "" {
		return nil, nil
	}
	params := url.Values{}
	// The 7.4.3.32 client names the prefix q (captured 2026-11-18); the
	// service still reads query as well and answers both the same.
	params.Set("q", prefix)
	params.Set("count", "10")
	params.Set("search_source", searchSourceHome)
	params.Set("user_is_login", "0")
	body, err := signedGetJSON(ctx, suggestAPI, params)
	if err != nil {
		return nil, err
	}
	items, err := parseSuggest(body)
	if err != nil {
		return nil, err
	}
	var out []string
	seen := map[string]bool{}
	for _, it := range items {
		t := strings.TrimSpace(it.Text)
		if t == "" || seen[t] {
			continue
		}
		seen[t] = true
		out = append(out, t)
	}
	return out, nil
}

// catalogDevice is the shared anonymous identity for signed catalog
// GETs (search/hot/suggest). It is reused across calls: search
// pagination cursors are bound to the identity that minted them, and
// re-registering per page both loses cursor state and burns a fresh
// SDI exchange each time. A failed request drops the identity and
// retries once with a fresh one.
var (
	catalogDeviceMu sync.Mutex
	catalogDevice   *device
)

func sharedCatalogDevice(ctx context.Context) (*device, error) {
	catalogDeviceMu.Lock()
	defer catalogDeviceMu.Unlock()
	if catalogDevice != nil {
		return catalogDevice, nil
	}
	dev, err := newDevice(ctx)
	if err != nil {
		return nil, err
	}
	catalogDevice = dev
	return dev, nil
}

func dropCatalogDevice(dev *device) {
	catalogDeviceMu.Lock()
	if catalogDevice == dev {
		catalogDevice = nil
	}
	catalogDeviceMu.Unlock()
}

// signedGetJSON sends a signed GET request (legacy V5 flavour, via
// signedAPIRequest) and returns the response body.
func signedGetJSON(ctx context.Context, api string, params url.Values) ([]byte, error) {
	ctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	for attempt := 0; attempt < 2; attempt++ {
		dev, err := sharedCatalogDevice(ctx)
		if err != nil {
			return nil, err
		}
		req, err := signedAPIRequest(ctx, http.MethodGet, api, params, nil, dev, signingNow())
		if err != nil {
			return nil, err
		}
		body, err := doJSON(req)
		if err == nil {
			return body, nil
		}
		dropCatalogDevice(dev)
		if ctx.Err() != nil {
			return nil, err
		}
	}
	return nil, errEmpty
}

// parseHotSearch reads the search page: the "guess what you want" row and
// the hot boards. Ported from the upstream SDK's ParseHotSearch.
func parseHotSearch(raw []byte) (*hotSearchResult, error) {
	var env struct {
		Code  flexString `json:"code"`
		Cells []struct {
			LynxData json.RawMessage `json:"lynx_data"`
		} `json:"data"`
	}
	if err := json.Unmarshal(raw, &env); err != nil {
		return nil, err
	}
	if env.Code.String() != "" && env.Code.String() != "0" {
		return nil, fmt.Errorf("plan code %s", env.Code.String())
	}
	type hotRow struct {
		ID      flexString `json:"series_id"`
		Title   string     `json:"title"`
		Cover   string     `json:"cover"`
		Count   flexInt    `json:"episode_cnt"`
		Type    flexInt    `json:"content_type"`
		Tips    string     `json:"card_tips"`
		RecText string     `json:"rec_text"`
		Tag     struct {
			Text string `json:"text"`
		} `json:"tag_info"`
	}
	type hotCell struct {
		Name   string   `json:"cell_name"`
		Rows   []hotRow `json:"video_data"`
		Topics []struct {
			ID    flexString `json:"topic_id"`
			Title string     `json:"title"`
			URL   string     `json:"url"`
			Info  []struct {
				Content string `json:"content"`
			} `json:"secondary_info_list"`
		} `json:"video_topic"`
		Boards []json.RawMessage `json:"cell_data"`
	}
	items := func(rows []hotRow) []HotItem {
		var out []HotItem
		for _, r := range rows {
			if r.ID.String() == "" {
				continue
			}
			out = append(out, HotItem{
				Position: len(out) + 1, SeriesID: r.ID.String(), Title: r.Title,
				CoverURL: r.Cover, CoverExpiresAt: urlLifetime(r.Cover), EpisodeCount: int(r.Count),
				ContentType: ContentType(r.Type), SearchScore: r.Tips, Heat: r.RecText, Tag: r.Tag.Text,
			})
		}
		return out
	}
	out := &hotSearchResult{}
	for _, c := range env.Cells {
		data := bytes.TrimSpace(c.LynxData)
		if len(data) == 0 || string(data) == "null" {
			continue
		}
		// lynx_data is a string holding JSON; accept it inline as well.
		if data[0] == '"' {
			var s string
			if err := json.Unmarshal(data, &s); err != nil {
				return nil, err
			}
			data = []byte(s)
		}
		var cells []hotCell
		if err := json.Unmarshal(data, &cells); err != nil {
			return nil, fmt.Errorf("lynx_data: %w", err)
		}
		for _, cell := range cells {
			if len(cell.Rows) > 0 {
				out.Guesses = append(out.Guesses, items(cell.Rows)...)
			}
			for _, rawBoard := range cell.Boards {
				var b hotCell
				if err := json.Unmarshal(rawBoard, &b); err != nil {
					return nil, err
				}
				board := HotBoard{Name: b.Name, Items: items(b.Rows)}
				for _, t := range b.Topics {
					topic := HotTopic{ID: t.ID.String(), Title: t.Title, Query: topicQuery(t.URL)}
					if len(t.Info) > 0 {
						topic.Heat = t.Info[0].Content
					}
					board.Topics = append(board.Topics, topic)
				}
				if len(board.Items) > 0 || len(board.Topics) > 0 {
					out.Boards = append(out.Boards, board)
				}
			}
		}
	}
	return out, nil
}

// topicQuery reads the search a topic opens from its dragon8662://search
// link (directQueryWord).
func topicQuery(link string) string {
	u, err := url.Parse(link)
	if err != nil {
		return ""
	}
	return u.Query().Get("directQueryWord")
}

// parseSuggest reads the autocomplete response, preferring the rich rows.
// Ported from the upstream SDK's ParseSuggest.
func parseSuggest(raw []byte) ([]Suggestion, error) {
	var env struct {
		Code flexString `json:"code"`
		Data struct {
			QueryKey string          `json:"query_key"`
			Plain    []string        `json:"query_result"`
			Rich     json.RawMessage `json:"query_result_v2"`
			Suggest  json.RawMessage `json:"suggest_result"`
		} `json:"data"`
	}
	if err := json.Unmarshal(raw, &env); err != nil {
		return nil, err
	}
	if env.Code.String() != "" && env.Code.String() != "0" {
		return nil, fmt.Errorf("suggest code %s", env.Code.String())
	}
	for _, list := range []json.RawMessage{env.Data.Rich, env.Data.Suggest} {
		if len(bytes.TrimSpace(list)) == 0 || string(bytes.TrimSpace(list)) == "null" {
			continue
		}
		var rows []struct {
			Name    string `json:"name"`
			Keyword string `json:"keyword"`
			Type    int    `json:"word_type"`
		}
		if err := json.Unmarshal(list, &rows); err != nil {
			continue
		}
		out := make([]Suggestion, 0, len(rows))
		for _, r := range rows {
			text := strings.TrimSpace(r.Name)
			if text == "" {
				continue
			}
			keyword := strings.TrimSpace(r.Keyword)
			if keyword == "" || len(keyword) > 40 || !isDigits(keyword) {
				// A word_type row may carry the query text in keyword; a long
				// numeric keyword is a content ID and is kept as the target.
				keyword = text
			}
			out = append(out, Suggestion{Text: text, Keyword: keyword, Kind: r.Type})
		}
		if len(out) > 0 {
			return out, nil
		}
	}
	out := make([]Suggestion, 0, len(env.Data.Plain))
	for _, w := range env.Data.Plain {
		if text := strings.TrimSpace(w); text != "" {
			out = append(out, Suggestion{Text: text, Keyword: text})
		}
	}
	return out, nil
}

// urlLifetime reads the signed lifetime out of an image or media URL.
//
// Image URLs carry "x-expires" (unix seconds) next to "x-signature"; the
// signature covers the path and the size template, so neither can be edited
// client-side. A URL without the parameter returns the zero time.
// Ported from the upstream SDK's URLLifetime.
func urlLifetime(raw string) time.Time {
	u, err := url.Parse(raw)
	if err != nil {
		return time.Time{}
	}
	raw2 := u.Query().Get("x-expires")
	if raw2 == "" {
		return time.Time{}
	}
	secs, err := strconv.ParseInt(raw2, 10, 64)
	if err != nil || secs <= 0 {
		return time.Time{}
	}
	return time.Unix(secs, 0)
}
