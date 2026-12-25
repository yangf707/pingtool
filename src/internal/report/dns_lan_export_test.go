package report

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"pingtool/internal/pinger"
)

func TestWriteDNSCSVAndLANCSV(t *testing.T) {
	tmp := t.TempDir()

	dnsPath := filepath.Join(tmp, "dns.csv")
	err := WriteDNSCSV(dnsPath, []pinger.DNSResult{
		{
			Server:  pinger.DNSServer{Addr: "223.5.5.5:53", Name: "=阿里"},
			Domain:  "example.com",
			Type:    "A",
			OK:      true,
			RTTMs:   12.3,
			TTL:     60,
			Answers: []string{"93.184.216.34"},
			CNAMEs:  []string{"cdn.example.com"},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	dnsData, err := os.ReadFile(dnsPath)
	if err != nil {
		t.Fatal(err)
	}
	s := string(dnsData)
	if !strings.HasPrefix(s, "\xEF\xBB\xBF") {
		t.Fatal("DNS CSV missing UTF-8 BOM")
	}
	if strings.Contains(s, "%!d") || !strings.Contains(s, ",60,") {
		t.Fatalf("DNS CSV TTL formatting broken: %q", s)
	}
	if !strings.Contains(s, "'=阿里") {
		t.Fatalf("DNS CSV missing formula injection protection: %q", s)
	}

	lanPath := filepath.Join(tmp, "lan.csv")
	err = WriteLANCSV(lanPath, []pinger.LANDevice{
		{
			IP:        "192.168.1.1",
			Online:    true,
			RTTMs:     1.5,
			MAC:       "04:03:12:AA:BB:CC",
			Vendor:    "Hikvision",
			Hostname:  "=IPC-01",
			DevType:   "监控/NVR",
			OpenPorts: []int{80, 554},
			Source:    "ICMP+ARP",
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	lanData, err := os.ReadFile(lanPath)
	if err != nil {
		t.Fatal(err)
	}
	ls := string(lanData)
	if !strings.HasPrefix(ls, "\xEF\xBB\xBF") || !strings.Contains(ls, "'=IPC-01") || !strings.Contains(ls, "80,554") {
		t.Fatalf("unexpected LAN CSV output: %q", ls)
	}

	// BuildLog must redact credentials in AlertEvent.Target
	logTxt := BuildLog(pinger.Config{}, nil, nil, []pinger.AlertEvent{
		{At: time.Now(), Target: "http://admin:topsecret@127.0.0.1/health", Level: "error", Message: "fail"},
	})
	if strings.Contains(logTxt, "topsecret") {
		t.Fatalf("BuildLog leaked credentials in alert event: %q", logTxt)
	}
}
