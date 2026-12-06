package main

import (
	_ "embed"
	"sync"

	"github.com/egoist/mygo/ui"
)

// logoPNG is the ZeroPlayer brand mark (orange-teal gradient + white
// play button), shown in the top-left of the nav bar. Embedded so the
// app needs no file beside the exe for it.
//
//go:embed icon/logo-new.png
var logoPNG []byte

var (
	logoOnce sync.Once
	logoImg  ui.ImageSource
)

// logoImage decodes the brand mark once, for the nav bar. It returns nil
// if the image cannot be decoded, and the nav bar falls back to text.
func logoImage() ui.ImageSource {
	logoOnce.Do(func() {
		img, err := ui.DecodeImage(logoPNG)
		if err == nil {
			logoImg = img
		}
	})
	return logoImg
}
