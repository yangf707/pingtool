package pinger

import (
	"context"
	"encoding/binary"
	"net"
	"testing"
	"time"
)

func TestDNSWireBuildAndParseAndLoopDefense(t *testing.T) {
	q, err := buildDNSQuery(0x1234, "example.com", 1)
	if err != nil {
		t.Fatal(err)
	}
	// Construct mock A response referencing question name via compression pointer 0xC00C
	resp := append([]byte(nil), q...)
	resp[2] = 0x81
	resp[3] = 0x80
	resp[6] = 0x00
	resp[7] = 0x01 // ANCOUNT=1
	ans := []byte{
		0xC0, 0x0C,             // ptr to example.com
		0x00, 0x01,             // A
		0x00, 0x01,             // IN
		0x00, 0x00, 0x00, 0x3C, // TTL=60
		0x00, 0x04,             // RDLEN=4
		93, 184, 216, 34,
	}
	resp = append(resp, ans...)
	parsed, err := parseDNSResponse(resp, 0x1234, 1)
	if err != nil {
		t.Fatal(err)
	}
	if len(parsed.ips) != 1 || parsed.ips[0] != "93.184.216.34" || parsed.minTTL != 60 {
		t.Fatalf("unexpected parsed DNS: %+v", parsed)
	}

	// Compression pointer self-loop must fail safely without hanging
	loop := make([]byte, 16)
	binary.BigEndian.PutUint16(loop[0:2], 0x1234)
	binary.BigEndian.PutUint16(loop[2:4], 0x8180)
	binary.BigEndian.PutUint16(loop[4:6], 1)
	loop[12] = 0xC0
	loop[13] = 0x0C
	if _, err := parseDNSResponse(loop, 0x1234, 1); err == nil {
		t.Fatal("expected error for DNS pointer loop")
	}

	// Local mock UDP DNS server end-to-end check
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer pc.Close()
	go func() {
		buf := make([]byte, 512)
		n, addr, err := pc.ReadFrom(buf)
		if err != nil || n < 12 {
			return
		}
		reply := append([]byte(nil), buf[:n]...)
		reply[2] = 0x81
		reply[3] = 0x80
		reply[6] = 0x00
		reply[7] = 0x01
		reply = append(reply, ans...)
		_, _ = pc.WriteTo(reply, addr)
	}()
	srv := DNSServer{Addr: pc.LocalAddr().String(), Name: "mock"}
	res := QueryDNS(context.Background(), srv, "example.com", "A", time.Second)
	if !res.OK || len(res.IPs) != 1 || res.IPs[0] != "93.184.216.34" {
		t.Fatalf("QueryDNS mock failed: %+v", res)
	}
}

func TestDNSInconsistencyAndPTR(t *testing.T) {
	arpa, ok := ReverseARPA("8.8.4.4")
	if !ok || arpa != "4.4.8.8.in-addr.arpa" {
		t.Fatalf("bad PTR arpa: %q (%v)", arpa, ok)
	}
	rs := []DNSResult{
		{OK: true, Answers: []string{"1.1.1.1"}, IPs: []string{"1.1.1.1"}},
		{OK: true, Answers: []string{"1.1.1.1"}, IPs: []string{"1.1.1.1"}},
		{OK: true, Answers: []string{"6.6.6.6"}, IPs: []string{"6.6.6.6"}},
	}
	MarkDNSInconsistency(rs)
	if rs[0].Inconsist || rs[1].Inconsist || !rs[2].Inconsist {
		t.Fatalf("bad inconsistency flags: %+v", rs)
	}
}

func TestOUIVendorAndDeviceGuess(t *testing.T) {
	if v := LookupVendor("04:03:12:AA:BB:CC"); v != "Hikvision" {
		t.Fatalf("expected Hikvision, got %q", v)
	}
	if v := LookupVendor("00-0C-29-11-22-33"); v != "VMware" {
		t.Fatalf("expected VMware, got %q", v)
	}
	if v := LookupVendor("70:DE:E2:01:02:03"); v != "Apple" {
		t.Fatalf("expected Apple (normalized key), got %q", v)
	}
	if dt := GuessDeviceType(true, "TP-Link", "", nil); dt != "路由器/网关" {
		t.Fatalf("expected 路由器/网关, got %q", dt)
	}
	if dt := GuessDeviceType(false, "Hikvision", "", []int{80, 554}); dt != "监控/NVR" {
		t.Fatalf("expected 监控/NVR, got %q", dt)
	}
	if dt := GuessDeviceType(false, "Synology", "NAS01", []int{80, 445}); dt != "存储 NAS" {
		t.Fatalf("expected 存储 NAS, got %q", dt)
	}
	if dt := GuessDeviceType(false, "", "", []int{9100}); dt != "打印机" {
		t.Fatalf("expected 打印机, got %q", dt)
	}
}

func TestNBSTATParser(t *testing.T) {
	q := buildNBSTATQuery()
	resp := append([]byte(nil), q[:len(q)-4]...) // header + encoded name
	// Type NBSTAT, Class IN, TTL 0, DataLen = 1 + 18*2 + 6 = 43
	resp = append(resp, 0x00, 0x21, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 43)
	resp = append(resp, 2) // NUM_NAMES = 2
	// Name 1: "OFFICE-PC      " <00> flags=0x0400 (unique)
	resp = append(resp, []byte("OFFICE-PC      ")...)
	resp = append(resp, 0x00, 0x04, 0x00)
	// Name 2: "WORKGROUP      " <00> flags=0x8400 (group)
	resp = append(resp, []byte("WORKGROUP      ")...)
	resp = append(resp, 0x00, 0x84, 0x00)
	// Unit ID (MAC)
	resp = append(resp, 0x00, 0x11, 0x32, 0xAA, 0xBB, 0xCC)

	host, grp, mac := parseNBSTATResponse(resp)
	if host != "OFFICE-PC" || grp != "WORKGROUP" || mac != "00:11:32:AA:BB:CC" {
		t.Fatalf("bad NBSTAT parse: host=%q grp=%q mac=%q", host, grp, mac)
	}
}
