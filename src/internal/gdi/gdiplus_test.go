//go:build windows

package gdi

import (
	"testing"

	"pingtool/internal/theme"
)

func TestStartupAndPenDispCallFunc(t *testing.T) {
	if err := Startup(); err != nil {
		t.Fatalf("GDI+ Startup failed: %v", err)
	}
	defer Shutdown()

	pen := getPen(theme.Accent, 1.8, DashSolid)
	if pen == 0 {
		t.Fatal("getPen via DispCallFunc returned 0")
	}
	dashed := getPen(theme.Amber, 1.2, DashDash)
	if dashed == 0 {
		t.Fatal("getPen dashed returned 0")
	}
	br := getBrush(theme.Surface)
	if br == 0 {
		t.Fatal("getBrush returned 0")
	}
	path := buildRoundRectPath(0, 0, 100, 40, 8)
	if path == 0 {
		t.Fatal("buildRoundRectPath returned 0")
	}
	procGdipDeletePath.Call(path)
}
