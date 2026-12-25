package pinger

import (
	"context"
	"crypto/tls"
	"encoding/binary"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestHTTPProbeAndRedirects(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/ok":
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("ok"))
		case "/err":
			w.WriteHeader(http.StatusInternalServerError)
		case "/badredir":
			w.Header().Set("Location", "file:///etc/passwd")
			w.WriteHeader(http.StatusFound)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	ip := net.ParseIP("127.0.0.1")
	tgtOK, err := ParseTarget(srv.URL + "/ok")
	if err != nil {
		t.Fatal(err)
	}
	if _, code, _, err := httpProbe(context.Background(), tgtOK, ip, 2*time.Second, false); err != nil || code != 200 {
		t.Fatalf("expected 200 OK, got code=%d err=%v", code, err)
	}

	tgtErr, _ := ParseTarget(srv.URL + "/err")
	if _, code, _, err := httpProbe(context.Background(), tgtErr, ip, 2*time.Second, false); err == nil || code != 500 {
		t.Fatalf("expected 500 error, got code=%d err=%v", code, err)
	}

	tgtBad, _ := ParseTarget(srv.URL + "/badredir")
	if _, _, _, err := httpProbe(context.Background(), tgtBad, ip, 2*time.Second, false); err == nil || !strings.Contains(err.Error(), "非 HTTP/HTTPS") {
		t.Fatalf("expected blocked redirect error, got %v", err)
	}

	// Verify TLS ServerName is still populated automatically when connecting by IP
	var gotSNI string
	var sniMu sync.Mutex
	tlsSrv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	tlsSrv.TLS = &tls.Config{
		GetConfigForClient: func(hello *tls.ClientHelloInfo) (*tls.Config, error) {
			sniMu.Lock()
			gotSNI = hello.ServerName
			sniMu.Unlock()
			return nil, nil
		},
	}
	tlsSrv.StartTLS()
	defer tlsSrv.Close()

	_, portStr, _ := net.SplitHostPort(tlsSrv.Listener.Addr().String())
	portNum, _ := strconv.Atoi(portStr)
	sniTarget := Target{Host: "sni.local.test", Port: portNum, Kind: KindHTTP, URL: "https://sni.local.test:" + portStr + "/", UseTLS: true}
	_, code, _, err := httpProbe(context.Background(), sniTarget, ip, 2*time.Second, true)
	if err != nil || code != 200 {
		t.Fatalf("TLS probe failed: code=%d err=%v", code, err)
	}
	sniMu.Lock()
	defer sniMu.Unlock()
	if gotSNI != "sni.local.test" {
		t.Fatalf("expected SNI sni.local.test, got %q", gotSNI)
	}
}

func TestPortScanOpenClosedAndBanner(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			_, _ = c.Write([]byte("SSH-2.0-AuditTest\r\n"))
			_ = c.Close()
		}
	}()
	openPort := ln.Addr().(*net.TCPAddr).Port
	closedPort := openPort + 1
	if closedPort > 65535 {
		closedPort = openPort - 1
	}

	var mu sync.Mutex
	var got []PortResult
	_, err = ScanPorts(context.Background(), "127.0.0.1", []int{openPort, closedPort}, 4, 500*time.Millisecond, true, func(r PortResult) {
		mu.Lock()
		got = append(got, r)
		mu.Unlock()
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 {
		t.Fatalf("expected 2 results, got %d", len(got))
	}
	foundOpen := false
	for _, r := range got {
		if r.Port == openPort {
			if !r.Open || !strings.Contains(r.Banner, "SSH-2.0-AuditTest") {
				t.Fatalf("unexpected open port result: %+v", r)
			}
			foundOpen = true
		}
	}
	if !foundOpen {
		t.Fatalf("open port %d not found in %+v", openPort, got)
	}

	allPorts, err := ParsePorts("all")
	if err != nil || len(allPorts) != 65535 {
		t.Fatalf("expected 65535 ports for 'all', got %d err=%v", len(allPorts), err)
	}
}

func TestDNSFallbackTCPAndCancelAndTie(t *testing.T) {
	// Combined mock UDP (returns TC=1) + TCP (returns valid A record) on same port
	tcpLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer tcpLn.Close()
	port := tcpLn.Addr().(*net.TCPAddr).Port
	udpPC, err := net.ListenPacket("udp", "127.0.0.1:"+strconv.Itoa(port))
	if err != nil {
		t.Fatal(err)
	}
	defer udpPC.Close()

	ans := []byte{
		0xC0, 0x0C, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x3C, 0x00, 0x04, 1, 2, 3, 4,
	}
	go func() {
		buf := make([]byte, 512)
		n, addr, err := udpPC.ReadFrom(buf)
		if err != nil || n < 12 {
			return
		}
		reply := append([]byte(nil), buf[:n]...)
		reply[2] = 0x83 // QR=1, TC=1, RD=1
		reply[3] = 0x80
		_, _ = udpPC.WriteTo(reply, addr)
	}()
	go func() {
		c, err := tcpLn.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		var lenBuf [2]byte
		if _, err := io.ReadFull(c, lenBuf[:]); err != nil {
			return
		}
		qLen := int(binary.BigEndian.Uint16(lenBuf[:]))
		q := make([]byte, qLen)
		if _, err := io.ReadFull(c, q); err != nil {
			return
		}
		reply := append([]byte(nil), q...)
		reply[2] = 0x81
		reply[3] = 0x80
		reply[6] = 0x00
		reply[7] = 0x01
		reply = append(reply, ans...)
		binary.BigEndian.PutUint16(lenBuf[:], uint16(len(reply)))
		_, _ = c.Write(lenBuf[:])
		_, _ = c.Write(reply)
	}()

	srv := DNSServer{Addr: "127.0.0.1:" + strconv.Itoa(port), Name: "tc-mock"}
	res := QueryDNS(context.Background(), srv, "example.com", "A", time.Second)
	if !res.OK || !res.TCPUsed || len(res.IPs) != 1 || res.IPs[0] != "1.2.3.4" || res.TTL != 60 {
		t.Fatalf("expected TCP fallback success, got %+v", res)
	}

	// Pre-canceled BatchDNSQuery must not return zero-value entries
	canceledCtx, cancel := context.WithCancel(context.Background())
	cancel()
	batch := BatchDNSQuery(canceledCtx, []DNSServer{srv}, "example.com", "A", time.Second, nil)
	if len(batch) != 1 || batch[0].Server.Addr != srv.Addr || batch[0].Err != "已取消" {
		t.Fatalf("unexpected canceled batch result: %+v", batch)
	}

	// 2-vs-2 tie must mark all 4 inconsistent deterministically
	rs := []DNSResult{
		{OK: true, Answers: []string{"1.1.1.1"}, IPs: []string{"1.1.1.1"}},
		{OK: true, Answers: []string{"1.1.1.1"}, IPs: []string{"1.1.1.1"}},
		{OK: true, Answers: []string{"2.2.2.2"}, IPs: []string{"2.2.2.2"}},
		{OK: true, Answers: []string{"2.2.2.2"}, IPs: []string{"2.2.2.2"}},
	}
	MarkDNSInconsistency(rs)
	for i, r := range rs {
		if !r.Inconsist {
			t.Fatalf("expected tie entry %d marked inconsistent, got %+v", i, rs)
		}
	}
}

func TestCIDRAliasSanitizedAndHuaweiSSH(t *testing.T) {
	pr := ParseTargetsText("192.168.10.1-2 # lab\x07\x1bname", 16, true)
	if len(pr.Targets) != 2 || pr.Targets[0].Alias != "labname" || pr.Targets[1].Alias != "labname" {
		t.Fatalf("CIDR/range alias was not sanitized: %+v", pr.Targets)
	}
	if dt := GuessDeviceType(false, "Huawei", "", []int{22}); dt != "网络设备" {
		t.Fatalf("expected Huawei+22 => 网络设备, got %q", dt)
	}
	if v := LookupVendor("70:DE:E2:00:11:22"); v != "Apple" {
		t.Fatalf("expected Apple, got %q", v)
	}
	if v := LookupVendor("EC:FA:BC:00:11:22"); v != "Espressif(IoT)" {
		t.Fatalf("expected Espressif(IoT), got %q", v)
	}
}

func TestAlertRedactsHTTPCredentials(t *testing.T) {
	tgt, err := ParseTarget("http://admin:s3cr3t@127.0.0.1:1/health")
	if err != nil {
		t.Fatal(err)
	}
	got := alertTargetLabel(tgt)
	if strings.Contains(got, "s3cr3t") {
		t.Fatalf("alert label leaked password: %q", got)
	}
}

func TestDiscoverLANLoopback(t *testing.T) {
	var found []LANDevice
	var mu sync.Mutex
	err := DiscoverLAN(context.Background(), []net.IP{net.ParseIP("127.0.0.1").To4()}, DiscoverOptions{
		UseICMP:     true,
		Concurrency: 1,
		Timeout:     500 * time.Millisecond,
	}, func(d LANDevice) {
		mu.Lock()
		found = append(found, d)
		mu.Unlock()
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(found) != 1 || !found[0].Online || !strings.Contains(found[0].Source, "ICMP") {
		t.Fatalf("expected loopback online via ICMP, got %+v", found)
	}
}
