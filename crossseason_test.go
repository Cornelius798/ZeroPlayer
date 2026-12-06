package main

import (
	"testing"

	"smovie/internal/hongguo"
)

// threeSeasons is a collection with three seasons, for cross-season tests.
func threeSeasons() []hongguo.Season {
	return []hongguo.Season{
		{Series: hongguo.Series{ID: "3000001", Title: "合集剧", EpisodeCount: 100, EpisodeLabel: "全100集"}, Index: 1},
		{Series: hongguo.Series{ID: "3000002", Title: "合集剧第二季", EpisodeCount: 521, EpisodeLabel: "全521集"}, Index: 2},
		{Series: hongguo.Series{ID: "3000003", Title: "合集剧第三季", EpisodeCount: 520, EpisodeLabel: "全520集"}, Index: 3},
	}
}

func crossSeasonApp(t *testing.T, seasons []hongguo.Season, playing string) *app {
	t.Helper()
	configOverride = t.TempDir()
	a := newApp()
	a.seasons["9000001"] = &loaded[[]hongguo.Season]{value: &seasons}
	a.detail = &hongguo.Detail{Series: hongguo.Series{ID: playing}, AlbumID: "9000001", VIDs: []string{"v1", "v2"}}
	return a
}

// The season after the one playing is found; the last has none.
func TestNextSeason(t *testing.T) {
	seasons := threeSeasons()
	a := crossSeasonApp(t, seasons, "3000001")
	s, ok := a.nextSeason()
	if !ok || s.ID != "3000002" {
		t.Fatalf("after S1: got %+v %v, want S2", s, ok)
	}
	a.detail = &hongguo.Detail{Series: hongguo.Series{ID: "3000002"}, AlbumID: "9000001", VIDs: []string{"v1", "v2"}}
	s, ok = a.nextSeason()
	if !ok || s.ID != "3000003" {
		t.Fatalf("after S2: got %+v %v, want S3", s, ok)
	}
	a.detail = &hongguo.Detail{Series: hongguo.Series{ID: "3000003"}, AlbumID: "9000001", VIDs: []string{"v1", "v2"}}
	if _, ok := a.nextSeason(); ok {
		t.Fatal("after the last season there is no next")
	}
}

// A single-season series has no next season.
func TestNextSeasonSingle(t *testing.T) {
	seasons := []hongguo.Season{
		{Series: hongguo.Series{ID: "3000001", Title: "合集剧", EpisodeCount: 100, EpisodeLabel: "全100集"}, Index: 1},
	}
	a := crossSeasonApp(t, seasons, "3000001")
	if _, ok := a.nextSeason(); ok {
		t.Fatal("a single season has no next")
	}
}

// An unreleased next season is skipped: it cannot play.
func TestNextSeasonSkipsUnreleased(t *testing.T) {
	seasons := []hongguo.Season{
		{Series: hongguo.Series{ID: "3000001", Title: "合集剧", EpisodeCount: 100, EpisodeLabel: "全100集"}, Index: 1},
		{Series: hongguo.Series{ID: "3000002", Title: "合集剧第二季", EpisodeCount: 521, EpisodeLabel: "全521集"}, Index: 2},
		{Series: hongguo.Series{ID: "3000003", Title: "合集剧第三季", EpisodeCount: 0, EpisodeLabel: ""}, Index: 3},
	}
	a := crossSeasonApp(t, seasons, "3000002")
	if _, ok := a.nextSeason(); ok {
		t.Fatal("an unreleased season is not a next season")
	}
}

// The player page learns there is a next season, so its next button and
// its end-of-episode flow reach the season's last episode.
func TestEpisodeHasNextSeason(t *testing.T) {
	seasons := threeSeasons()
	a := crossSeasonApp(t, seasons, "3000001")
	if info := a.episode(1, 0); !info.HasNextSeason {
		t.Errorf("S1's last episode: HasNextSeason false, want true: %+v", info)
	}
	a.detail = &hongguo.Detail{Series: hongguo.Series{ID: "3000003"}, AlbumID: "9000001", VIDs: []string{"v1", "v2"}}
	if info := a.episode(1, 0); info.HasNextSeason {
		t.Errorf("S3's last episode: HasNextSeason true, want false: %+v", info)
	}
}
