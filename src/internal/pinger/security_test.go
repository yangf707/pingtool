package pinger

import (
	"context"
	"testing"
	"time"
)

func TestValidateHostRejectsInjection(t *testing.T) {
	bad := []string{
		"",
		"-l",
		"-t",
		"8.8.8.8&calc.exe",
		"8.8.8.8|whoami",
		"8.8.8.8;id",
		"host\r\nInjected: 1",
		"host name",
		"host%PATH%",
		"host\"quote",
		"host<script>",
		"file:///c:/windows/win.ini",
	}
	for _, h := range bad {
		if _, err := ValidateHost(h); err == nil {
			t.Errorf("expected ValidateHost(%q) to fail", h)
		}
	}
	good := []string{
		"8.8.8.8",
		"::1",
		"[::1]",
		"2001:db8::1",
		"www.baidu.com",
		"my-server_01.internal.local",
	}
	for _, h := range good {
		if _, err := ValidateHost(h); err != nil {
			t.Errorf("expected ValidateHost(%q) to pass, got %v", h, err)
		}
	}
}

func TestParseTargetsRejectsBadHostAndSanitizesAlias(t *testing.T) {
	res := ParseTargetsText("8.8.8.8&calc.exe\n127.0.0.1 # 正常\x07\x00备注", 10, true)
	if len(res.Invalid) != 1 {
		t.Fatalf("expected 1 invalid, got %d: %v", len(res.Invalid), res.Invalid)
	}
	if len(res.Targets) != 1 || res.Targets[0].Alias != "正常备注" {
		t.Fatalf("unexpected alias sanitization: %+v", res.Targets)
	}
}

func TestEnginePauseResumeStopConcurrency(t *testing.T) {
	cfg := Config{
		Mode:        ModeContinuous,
		Interval:    30 * time.Millisecond,
		Timeout:     200 * time.Millisecond,
		Concurrency: 2,
		PacketSize:  32,
	}
	tgts := ParseTargetsText("127.0.0.1", 10, true).Targets
	eng := New(cfg, tgts)
	if err := eng.Start(); err != nil {
		t.Fatal(err)
	}
	time.Sleep(80 * time.Millisecond)
	eng.Pause()
	eng.Pause() // idempotent
	eng.Stop()
	eng.Resume() // safe after Stop
	eng.Stop()   // idempotent
	time.Sleep(100 * time.Millisecond)
	if eng.Running() {
		t.Fatal("engine should have stopped")
	}
	// TraceRoute rejects injected host before calling ICMP
	if _, err := TraceRoute(context.Background(), "127.0.0.1&calc", TraceOptions{}, nil); err == nil {
		t.Fatal("expected TraceRoute to reject injected host")
	}
}
