package hongguo

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func discoveryFixture(t *testing.T, name string) []byte {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("testdata", name))
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// Ported from the upstream SDK's TestParseSuggestPrefersRichRows.
func TestParseSuggestPrefersRichRows(t *testing.T) {
	got, err := parseSuggest(discoveryFixture(t, "suggest-response.json"))
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 {
		t.Fatalf("suggestions = %+v", got)
	}
	if got[0].Text != "Fixture Word One" || got[0].Keyword != "7100000000000101" || got[0].Kind != 2 {
		t.Fatalf("first = %+v", got[0])
	}
	// A text keyword stays the text.
	if got[1].Keyword != "Fixture Word Two" {
		t.Fatalf("second = %+v", got[1])
	}
}

// Ported from the upstream SDK's TestParseHotSearchReadsLynxLists.
func TestParseHotSearchReadsLynxLists(t *testing.T) {
	hot, err := parseHotSearch(discoveryFixture(t, "hot-search.json"))
	if err != nil {
		t.Fatal(err)
	}
	if len(hot.Guesses) != 2 || hot.Guesses[0].SeriesID != "7100000000000801" || hot.Guesses[1].Position != 2 {
		t.Fatalf("guesses = %+v", hot.Guesses)
	}
	var names []string
	for _, b := range hot.Boards {
		names = append(names, b.Name)
	}
	if strings.Join(names, ",") != "短剧热搜榜,漫剧热搜榜,热点话题榜" {
		t.Fatalf("boards = %v", names)
	}
	item := hot.Boards[0].Items[0]
	if item.Position != 1 || item.SeriesID != "7100000000000811" || item.SearchScore != "389万热搜值" ||
		item.Heat != "4011万热度" || item.EpisodeCount == 0 || item.ContentType != 1 || item.CoverExpiresAt.IsZero() {
		t.Fatalf("item = %+v", item)
	}
	if hot.Boards[1].Items[0].ContentType != 1004 {
		t.Fatalf("comic item = %+v", hot.Boards[1].Items[0])
	}
	topic := hot.Boards[2].Topics[0]
	if len(hot.Boards[2].Items) != 0 || topic.ID != "7100000000001015" || topic.Query != "Fixture topic 15" || topic.Heat == "" {
		t.Fatalf("topics = %+v", hot.Boards[2])
	}
}
