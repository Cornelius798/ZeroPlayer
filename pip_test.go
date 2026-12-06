package main

import (
	"net/http"
	"strings"
	"testing"
	"time"
)

// The player page asks the app to open the PiP window, from where the
// episode is.
func TestPipEndpoint(t *testing.T) {
	var got float64
	var called bool
	lib := &library{dir: t.TempDir(), jobs: map[string]*job{}, quals: map[string][]int{}}
	srv, err := startMediaServer(lib, playerEvents{pip: func(pos float64) { called = true; got = pos }})
	if err != nil {
		t.Fatal(err)
	}
	resp, err := http.Post(srv.base+"/pip?t=42.5", "", nil)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusNoContent {
		t.Fatalf("POST /pip: status %d, want 204", resp.StatusCode)
	}
	// The handler calls the event on the spot; give it a moment.
	deadline := time.Now().Add(2 * time.Second)
	for !called && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if !called || got != 42.5 {
		t.Fatalf("pip event: called %v pos %v, want true 42.5", called, got)
	}
	// A bad position is ignored.
	resp, err = http.Post(srv.base+"/pip?t=nope", "", nil)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusNoContent {
		t.Fatalf("POST /pip bad: status %d, want 204", resp.StatusCode)
	}
}

// Closing the small window hands the episode back to the main player,
// from where it was.
func TestPipCloseEndpoint(t *testing.T) {
	var got float64
	var called bool
	lib := &library{dir: t.TempDir(), jobs: map[string]*job{}, quals: map[string][]int{}}
	srv, err := startMediaServer(lib, playerEvents{pipClose: func(pos float64) { called = true; got = pos }})
	if err != nil {
		t.Fatal(err)
	}
	resp, err := http.Post(srv.base+"/pip-close?t=99.5", "", nil)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusNoContent {
		t.Fatalf("POST /pip-close: status %d, want 204", resp.StatusCode)
	}
	deadline := time.Now().Add(2 * time.Second)
	for !called && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if !called || got != 99.5 {
		t.Fatalf("pipClose event: called %v pos %v, want true 99.5", called, got)
	}
}

// The player page carries the PiP button and the PiP-mode start.
func TestPlayerPageHasPip(t *testing.T) {
	for _, want := range []string{`id="pip"`, `title="画中画 (P)"`, `/pip?t=`, `qp.get('pip')`, `pipStart`,
		// The small window shows only play/pause and close.
		`id="pipbar"`, `id="pipplay"`, `id="pipclose"`, `body.pip`,
		// The main player parks while it plays, and takes the episode
		// back when it closes.
		`setPipMode`, `resumeFromPip`, `/pip-close?t=`, `sendBeacon`, `pipMode`} {
		if !strings.Contains(playerHTML, want) {
			t.Errorf("player page lacks %q", want)
		}
	}
}
