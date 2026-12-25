package pinger

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptrace"
	"strconv"
	"strings"
	"time"
)

func httpProbe(ctx context.Context, target Target, resolvedIP net.IP, timeout time.Duration, insecureSkipVerify bool) (rtt time.Duration, statusCode int, tlsMs float64, err error) {
	reqCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	var tlsStart time.Time
	var tlsDur time.Duration
	trace := &httptrace.ClientTrace{
		TLSHandshakeStart: func() {
			tlsStart = time.Now()
		},
		TLSHandshakeDone: func(_ tls.ConnectionState, _ error) {
			if !tlsStart.IsZero() {
				tlsDur = time.Since(tlsStart)
			}
		},
	}

	dialAddr := net.JoinHostPort(resolvedIP.String(), strconv.Itoa(target.Port))
	dialer := &net.Dialer{Timeout: timeout}
	transport := &http.Transport{
		DisableKeepAlives: true,
		DialContext: func(dctx context.Context, network, addr string) (net.Conn, error) {
			// 首次请求直连已解析的 IP，保留原始 Host/SNI；重定向目标按正常地址拨号。
			if strings.EqualFold(hostOnly(addr), target.Host) {
				return dialer.DialContext(dctx, network, dialAddr)
			}
			return dialer.DialContext(dctx, network, addr)
		},
		TLSClientConfig: &tls.Config{
			MinVersion:         tls.VersionTLS12,
			InsecureSkipVerify: insecureSkipVerify,
		},
		TLSHandshakeTimeout:    timeout,
		ResponseHeaderTimeout:  timeout,
		MaxResponseHeaderBytes: 64 << 10,
	}
	defer transport.CloseIdleConnections()

	client := &http.Client{
		Transport: transport,
		Timeout:   timeout,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			scheme := strings.ToLower(req.URL.Scheme)
			if scheme != "http" && scheme != "https" {
				return errors.New("已阻止重定向到非 HTTP/HTTPS 协议")
			}
			if len(via) >= 3 {
				return http.ErrUseLastResponse
			}
			return nil
		},
	}

	req, err := http.NewRequestWithContext(httptrace.WithClientTrace(reqCtx, trace), http.MethodGet, target.URL, nil)
	if err != nil {
		return 0, 0, 0, err
	}
	req.Header.Set("User-Agent", "PingTool-Pro/2.0")

	start := time.Now()
	resp, err := client.Do(req)
	rtt = time.Since(start)
	tlsMs = float64(tlsDur) / float64(time.Millisecond)
	if err != nil {
		if errors.Is(err, context.DeadlineExceeded) {
			return rtt, 0, tlsMs, errors.New("HTTP 请求超时")
		}
		if errors.Is(err, context.Canceled) {
			return rtt, 0, tlsMs, errors.New("已取消")
		}
		return rtt, 0, tlsMs, friendlyHTTPErr(err)
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))

	if resp.StatusCode >= 400 {
		return rtt, resp.StatusCode, tlsMs, fmt.Errorf("HTTP %d %s", resp.StatusCode, http.StatusText(resp.StatusCode))
	}
	return rtt, resp.StatusCode, tlsMs, nil
}

func hostOnly(addr string) string {
	h, _, err := net.SplitHostPort(addr)
	if err == nil {
		return h
	}
	return addr
}

func friendlyHTTPErr(err error) error {
	s := err.Error()
	switch {
	case strings.Contains(s, "x509:") || strings.Contains(s, "certificate"):
		return errors.New("TLS 证书校验失败（可在设置中忽略证书错误）")
	case strings.Contains(s, "refused"):
		return errors.New("连接被拒绝")
	case strings.Contains(s, "reset"):
		return errors.New("连接被重置")
	case strings.Contains(s, "timeout") || strings.Contains(s, "deadline exceeded"):
		return errors.New("HTTP 请求超时")
	default:
		if len(s) > 80 {
			s = s[:80] + "…"
		}
		return errors.New(s)
	}
}
