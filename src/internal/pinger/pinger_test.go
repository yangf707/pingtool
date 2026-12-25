package pinger

import (
	"context"
	"strings"
	"testing"
	"time"
)

func TestParseTargetsText(t *testing.T) {
	input := `
# 全行注释
8.8.8.8 # Google DNS
192.168.1.1-4 # 网关段
10.0.0.0/30:443 # 小网段TCP
https://example.com/health # 健康检测
https://example.com/a#frag # 带fragment
[::1]:443
8.8.8.8 # 重复项应去重
bad host name here
`
	res := ParseTargetsText(input, 100, true)
	if len(res.Invalid) != 1 {
		t.Fatalf("expected 1 invalid, got %d: %v", len(res.Invalid), res.Invalid)
	}
	if res.Duplicates != 1 {
		t.Fatalf("expected 1 dup, got %d", res.Duplicates)
	}
	if len(res.Targets) != 10 {
		t.Fatalf("expected 10 targets, got %d: %+v", len(res.Targets), res.Targets)
	}
	if res.Targets[0].Alias != "Google DNS" {
		t.Fatalf("alias lost: %+v", res.Targets[0])
	}
	if res.Targets[1].Host != "192.168.1.1" || res.Targets[4].Host != "192.168.1.4" {
		t.Fatalf("range expansion wrong: %+v", res.Targets[1:5])
	}
	if res.Targets[5].Kind != KindTCP || res.Targets[5].Port != 443 || res.Targets[5].Host != "10.0.0.1" {
		t.Fatalf("cidr+port wrong: %+v", res.Targets[5])
	}
	if res.Targets[7].Kind != KindHTTP || !res.Targets[7].UseTLS || res.Targets[7].Alias != "健康检测" {
		t.Fatalf("https parse wrong: %+v", res.Targets[7])
	}
	if res.Targets[8].URL != "https://example.com/a#frag" || res.Targets[8].Alias != "带fragment" {
		t.Fatalf("fragment+alias parse wrong: %+v", res.Targets[8])
	}
}

func TestParsePorts(t *testing.T) {
	ports, err := ParsePorts("443, 80, 8000-8002, 80")
	if err != nil {
		t.Fatal(err)
	}
	if len(ports) != 5 || ports[0] != 80 || ports[4] != 8002 {
		t.Fatalf("unexpected ports: %v", ports)
	}
	for _, kw := range []string{"all", "ALL", "*", "全部", "1-65535"} {
		all, err := ParsePorts(kw)
		if err != nil {
			t.Fatalf("ParsePorts(%q) failed: %v", kw, err)
		}
		if len(all) != 65535 || all[0] != 1 || all[65534] != 65535 {
			t.Fatalf("ParsePorts(%q) unexpected: len=%d first=%d last=%d", kw, len(all), all[0], all[len(all)-1])
		}
	}
	if _, err := ParsePorts("99999"); err == nil {
		t.Fatal("expected error for port 99999")
	}
}

func TestEngineLoopback(t *testing.T) {
	cfg := Config{
		Mode:        ModeCount,
		Count:       3,
		Interval:    50 * time.Millisecond,
		Timeout:     1000 * time.Millisecond,
		Concurrency: 4,
		HighLatency: 100 * time.Millisecond,
		PacketSize:  32,
	}
	tgt := ParseTargetsText("127.0.0.1 # 回环测试", 10, true).Targets
	eng := New(cfg, tgt)
	if err := eng.Start(); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(4 * time.Second)
	for eng.Running() && time.Now().Before(deadline) {
		time.Sleep(50 * time.Millisecond)
	}
	if eng.Running() {
		eng.Stop()
		t.Fatal("engine did not finish in time")
	}
	snaps := eng.Snapshot()
	if len(snaps) != 1 || snaps[0].Sent != 3 || snaps[0].Recv != 3 {
		t.Fatalf("unexpected snapshot: %+v", snaps)
	}
	if snaps[0].SparkLen != 3 || snaps[0].P95 <= 0 {
		t.Fatalf("spark/p95 not populated: spark=%d p95=%.2f", snaps[0].SparkLen, snaps[0].P95)
	}
	probes := eng.Probes(0)
	if len(probes) != 3 {
		t.Fatalf("expected 3 probes, got %d", len(probes))
	}
}

func TestTraceLoopback(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	var hops []TraceHop
	ip, err := TraceRoute(ctx, "127.0.0.1", TraceOptions{MaxHops: 3, ProbesPerHop: 1, Timeout: 500 * time.Millisecond}, func(h TraceHop) {
		hops = append(hops, h)
	})
	if err != nil {
		t.Fatal(err)
	}
	if !ip.IsLoopback() || len(hops) == 0 || !hops[0].Reached {
		t.Fatalf("unexpected trace loopback: ip=%v hops=%+v", ip, hops)
	}
	if !strings.Contains(hops[0].IP, "127.0.0.1") {
		t.Fatalf("expected 127.0.0.1 responder, got %+v", hops[0])
	}
}
