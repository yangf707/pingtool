package report

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"pingtool/internal/pinger"
)

func TestCSVSafeFormulaInjection(t *testing.T) {
	cases := []struct {
		in, want string
	}{
		{"=cmd|' /C calc'!A0", "'=cmd|' /C calc'!A0"},
		{"+SUM(A1)", "'+SUM(A1)"},
		{"-1+1", "'-1+1"},
		{"@HYPERLINK(\"http://evil\")", "'@HYPERLINK(\"http://evil\")"},
		{"normal", "normal"},
	}
	for _, c := range cases {
		if got := csvSafe(c.in); got != c.want {
			t.Errorf("csvSafe(%q) = %q, want %q", c.in, got, c.want)
		}
	}
}

func TestWriteCSVAndHTMLSecurity(t *testing.T) {
	statuses := []pinger.TargetStatus{
		{
			Target: pinger.Target{
				Host:  "example.com",
				Kind:  pinger.KindHTTP,
				URL:   "https://admin:secret@example.com/health",
				Alias: "=cmd|' /C calc'!A0",
			},
			Sent:    1,
			Recv:    0,
			Fail:    1,
			LastErr: `<script>alert(1)</script>`,
		},
	}
	alerts := []pinger.AlertEvent{
		{
			At:      time.Now(),
			Target:  "https://admin:secret@example.com/health",
			Level:   `ok" onclick="alert(1)`,
			Message: `<img src=x onerror=alert(1)>`,
		},
	}

	tmp := filepath.Join(t.TempDir(), "out.csv")
	if err := WriteCSV(tmp, statuses, 100); err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(tmp)
	if err != nil {
		t.Fatal(err)
	}
	csvStr := string(b)
	if strings.Contains(csvStr, "secret") {
		t.Fatalf("password leaked into CSV: %s", csvStr)
	}
	if !strings.Contains(csvStr, "'=cmd|") {
		t.Fatalf("CSV formula not neutralized: %s", csvStr)
	}

	htmlDoc := BuildHTMLReport(pinger.Config{}, statuses, nil, alerts)
	if !strings.Contains(htmlDoc, "Content-Security-Policy") {
		t.Fatal("missing CSP meta header in HTML report")
	}
	if strings.Contains(htmlDoc, "secret") {
		t.Fatal("password leaked into HTML report")
	}
	if strings.Contains(htmlDoc, `onclick="alert(1)`) {
		t.Fatal("alert level attribute injection possible in HTML report")
	}
	if strings.Contains(htmlDoc, `<script>alert(1)</script>`) || strings.Contains(htmlDoc, `<img src=x`) {
		t.Fatal("unescaped HTML in report")
	}
}
