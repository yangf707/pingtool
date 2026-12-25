package config

import (
	"os"
	"path/filepath"
	"testing"
)

func TestConfigSaveLoadAndClamping(t *testing.T) {
	tmp := t.TempDir()
	t.Setenv("APPDATA", tmp)

	// Missing file returns defaults
	def := Load()
	if def.Count != 50 || len(def.Presets) == 0 {
		t.Fatalf("unexpected defaults: %+v", def)
	}

	// Save & reload valid settings
	s := Default()
	s.LastTargets = "127.0.0.1 # local"
	s.Mode = 2
	s.Count = 123
	s.PacketSize = 1200
	s.AlwaysOnTop = true
	s.InsecureHTTPS = true
	s.AlertLossPct = 33.5
	s.Presets = []Preset{{Name: "测试组", Targets: "127.0.0.1"}}
	if err := Save(s); err != nil {
		t.Fatal(err)
	}
	got := Load()
	if got.LastTargets != s.LastTargets || got.Mode != 2 || got.Count != 123 || got.PacketSize != 1200 || !got.AlwaysOnTop || !got.InsecureHTTPS || got.AlertLossPct != 33.5 || len(got.Presets) != 1 {
		t.Fatalf("round-trip mismatch: %+v", got)
	}

	// Out-of-bounds clamping
	badPath := filepath.Join(tmp, "PingToolPro", "config.json")
	if err := os.WriteFile(badPath, []byte(`{"mode":99,"count":-5,"concurrency":99999,"packet_size":999999,"alert_loss_pct":250,"alert_cooldown_s":1}`), 0600); err != nil {
		t.Fatal(err)
	}
	clamped := Load()
	if clamped.Mode != 0 || clamped.Count != 50 || clamped.Concurrency != 1024 || clamped.PacketSize != 65500 || clamped.AlertLossPct != 100 || clamped.AlertCooldownS != 15 {
		t.Fatalf("clamping failed: %+v", clamped)
	}

	// Corrupted JSON falls back cleanly
	if err := os.WriteFile(badPath, []byte(`{invalid`), 0600); err != nil {
		t.Fatal(err)
	}
	fb := Load()
	if fb.Count != 50 || len(fb.Presets) == 0 {
		t.Fatalf("corrupted fallback failed: %+v", fb)
	}
}
