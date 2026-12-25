package pinger

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

// DNSServer 表示待测试的 DNS 服务器。
type DNSServer struct {
	Addr string // IP 或 host:port
	Name string // 友好名称（如“阿里 DNS”）
}

// DNSResult 表示单台 DNS 服务器的检测结果。
type DNSResult struct {
	Server     DNSServer
	Domain     string
	Type       string
	OK         bool
	RTTMs      float64
	TTL        uint32
	RCode      uint8
	Answers    []string // 格式化后的记录值（如 IP、CNAME 目标、MX、TXT、PTR）
	CNAMEs     []string // CNAME 链（若有）
	IPs        []string // A/AAAA IP 列表（方便导入主列表或做一致性对比）
	TCPUsed    bool
	Inconsist  bool // 与多数派结果不一致（疑似劫持/污染或解析分流）
	Err        string
}

// DNSTypeCode 返回记录类型对应的 RFC 1035 QTYPE。
func DNSTypeCode(qtype string) (uint16, bool) {
	switch strings.ToUpper(strings.TrimSpace(qtype)) {
	case "A":
		return 1, true
	case "NS":
		return 2, true
	case "CNAME":
		return 5, true
	case "PTR":
		return 12, true
	case "MX":
		return 15, true
	case "TXT":
		return 16, true
	case "AAAA":
		return 28, true
	default:
		return 0, false
	}
}

func dnsRCodeText(code uint8) string {
	switch code {
	case 0:
		return "NOERROR"
	case 1:
		return "格式错误 (FORMERR)"
	case 2:
		return "服务器故障 (SERVFAIL)"
	case 3:
		return "域名不存在 (NXDOMAIN)"
	case 4:
		return "不支持该查询 (NOTIMP)"
	case 5:
		return "服务器拒绝 (REFUSED)"
	default:
		return fmt.Sprintf("RCODE %d", code)
	}
}

// ReverseARPA 将 IPv4/IPv6 地址转换为 PTR 反向查询域名。
func ReverseARPA(ipStr string) (string, bool) {
	ip := net.ParseIP(strings.TrimSpace(ipStr))
	if ip == nil {
		return "", false
	}
	if ip4 := ip.To4(); ip4 != nil {
		return fmt.Sprintf("%d.%d.%d.%d.in-addr.arpa", ip4[3], ip4[2], ip4[1], ip4[0]), true
	}
	ip16 := ip.To16()
	if ip16 == nil {
		return "", false
	}
	var b strings.Builder
	for i := len(ip16) - 1; i >= 0; i-- {
		fmt.Fprintf(&b, "%x.%x.", ip16[i]&0x0F, ip16[i]>>4)
	}
	b.WriteString("ip6.arpa")
	return b.String(), true
}

// ParseDNSServers 解析多行 DNS 服务器列表（支持 `223.5.5.5 # 阿里 DNS` 或 `10.0.0.2:5353`）。
func ParseDNSServers(text string) (servers []DNSServer, invalid []string) {
	text = strings.ReplaceAll(text, "\r\n", "\n")
	text = strings.ReplaceAll(text, "\r", "\n")
	seen := make(map[string]struct{})
	for _, raw := range strings.Split(text, "\n") {
		clean, alias := splitInlineAlias(raw)
		if clean == "" {
			continue
		}
		addr := clean
		host, portStr, err := net.SplitHostPort(clean)
		if err == nil {
			h, herr := ValidateHost(host)
			if herr != nil {
				invalid = append(invalid, clean)
				continue
			}
			p, perr := parsePort(portStr)
			if perr != nil {
				invalid = append(invalid, clean)
				continue
			}
			addr = net.JoinHostPort(h, strconv.Itoa(p))
		} else {
			h, herr := ValidateHost(clean)
			if herr != nil {
				invalid = append(invalid, clean)
				continue
			}
			addr = net.JoinHostPort(h, "53")
		}
		key := strings.ToLower(addr)
		if _, dup := seen[key]; dup {
			continue
		}
		seen[key] = struct{}{}
		servers = append(servers, DNSServer{
			Addr: addr,
			Name: SanitizeText(alias, 64),
		})
	}
	return servers, invalid
}

// BatchDNSQuery 并发对多台 DNS 服务器执行专项查询并标记结果一致性。
func BatchDNSQuery(ctx context.Context, servers []DNSServer, domain, qtype string, timeout time.Duration, onResult func(DNSResult)) []DNSResult {
	if timeout <= 0 {
		timeout = 2 * time.Second
	}
	domain = strings.TrimSpace(strings.TrimSuffix(domain, "."))
	qtype = strings.ToUpper(strings.TrimSpace(qtype))
	if qtype == "PTR" {
		if arpa, ok := ReverseARPA(domain); ok {
			domain = arpa
		}
	}

	results := make([]DNSResult, len(servers))
	for i, srv := range servers {
		results[i] = DNSResult{Server: srv, Domain: domain, Type: qtype, Err: "已取消"}
	}
	var wg sync.WaitGroup
	sem := make(chan struct{}, 32)
	for i, srv := range servers {
		wg.Add(1)
		go func(idx int, s DNSServer) {
			defer wg.Done()
			select {
			case sem <- struct{}{}:
			case <-ctx.Done():
				return
			}
			defer func() { <-sem }()
			r := QueryDNS(ctx, s, domain, qtype, timeout)
			results[idx] = r
			if onResult != nil && ctx.Err() == nil {
				onResult(r)
			}
		}(i, srv)
	}
	wg.Wait()
	MarkDNSInconsistency(results)
	return results
}

// MarkDNSInconsistency 当多个 DNS 返回成功但记录集合不同时，将非多数派标记为不一致。
func MarkDNSInconsistency(results []DNSResult) {
	freq := make(map[string]int)
	okCount := 0
	for _, r := range results {
		if !r.OK || len(r.Answers) == 0 {
			continue
		}
		sig := dnsResultSignature(r)
		freq[sig]++
		okCount++
	}
	if okCount < 2 || len(freq) <= 1 {
		return
	}
	bestSig := ""
	bestCnt := 0
	tied := false
	for sig, cnt := range freq {
		if cnt > bestCnt {
			bestCnt = cnt
			bestSig = sig
			tied = false
		} else if cnt == bestCnt {
			tied = true
		}
	}
	for i := range results {
		if !results[i].OK || len(results[i].Answers) == 0 {
			continue
		}
		if tied || dnsResultSignature(results[i]) != bestSig {
			results[i].Inconsist = true
		}
	}
}

func dnsResultSignature(r DNSResult) string {
	vals := r.IPs
	if len(vals) == 0 {
		vals = r.Answers
	}
	cp := make([]string, len(vals))
	copy(cp, vals)
	sort.Strings(cp)
	return strings.Join(cp, ",")
}

// QueryDNS 向单台 DNS 服务器发送 RFC 1035 查询（UDP 优先，遇 TC=1 自动回退 TCP）。
func QueryDNS(ctx context.Context, srv DNSServer, domain, qtype string, timeout time.Duration) DNSResult {
	qtype = strings.ToUpper(strings.TrimSpace(qtype))
	domain = strings.TrimSpace(strings.TrimSuffix(domain, "."))
	if qtype == "PTR" {
		if arpa, ok := ReverseARPA(domain); ok {
			domain = arpa
		}
	}
	res := DNSResult{Server: srv, Domain: domain, Type: qtype}
	qCode, ok := DNSTypeCode(res.Type)
	if !ok {
		res.Err = "不支持的记录类型: " + res.Type
		return res
	}
	if _, err := ValidateHost(domain); err != nil {
		res.Err = "域名无效: " + err.Error()
		return res
	}
	addr := srv.Addr
	if _, _, err := net.SplitHostPort(addr); err != nil {
		addr = net.JoinHostPort(addr, "53")
	}

	var idBytes [2]byte
	_, _ = rand.Read(idBytes[:])
	txID := binary.BigEndian.Uint16(idBytes[:])

	pkt, err := buildDNSQuery(txID, domain, qCode)
	if err != nil {
		res.Err = err.Error()
		return res
	}

	start := time.Now()
	resp, usedTCP, err := exchangeDNSUDP(ctx, addr, pkt, timeout)
	if err == nil && len(resp) >= 12 && (resp[2]&0x02) != 0 {
		// Truncated (TC=1) -> retry over TCP
		tcpResp, terr := exchangeDNSTCP(ctx, addr, pkt, timeout)
		if terr == nil {
			resp = tcpResp
			usedTCP = true
		}
	}
	res.RTTMs = float64(time.Since(start)) / float64(time.Millisecond)
	res.TCPUsed = usedTCP
	if err != nil {
		if errors.Is(err, context.DeadlineExceeded) || strings.Contains(err.Error(), "timeout") {
			res.Err = "DNS 查询超时"
		} else if errors.Is(err, context.Canceled) {
			res.Err = "已取消"
		} else {
			res.Err = SanitizeText(err.Error(), 96)
		}
		return res
	}

	parsed, perr := parseDNSResponse(resp, txID, qCode)
	if perr != nil {
		res.Err = perr.Error()
		return res
	}
	res.RCode = parsed.rcode
	res.TTL = parsed.minTTL
	res.Answers = parsed.answers
	res.CNAMEs = parsed.cnames
	res.IPs = parsed.ips
	if parsed.rcode != 0 {
		res.Err = dnsRCodeText(parsed.rcode)
		return res
	}
	if len(parsed.answers) == 0 && len(parsed.cnames) == 0 {
		res.Err = "无匹配记录 (NODATA)"
		return res
	}
	res.OK = true
	return res
}

func buildDNSQuery(txID uint16, domain string, qtype uint16) ([]byte, error) {
	domain = strings.TrimSuffix(strings.TrimSpace(domain), ".")
	if domain == "" {
		return nil, errors.New("域名为空")
	}
	labels := strings.Split(domain, ".")
	buf := make([]byte, 12, 12+len(domain)+6)
	binary.BigEndian.PutUint16(buf[0:2], txID)
	binary.BigEndian.PutUint16(buf[2:4], 0x0100) // RD=1
	binary.BigEndian.PutUint16(buf[4:6], 1)      // QDCOUNT=1
	for _, lbl := range labels {
		if len(lbl) == 0 || len(lbl) > 63 {
			return nil, fmt.Errorf("域名标签无效: %q", lbl)
		}
		buf = append(buf, byte(len(lbl)))
		buf = append(buf, lbl...)
	}
	buf = append(buf, 0) // terminator
	var tail [4]byte
	binary.BigEndian.PutUint16(tail[0:2], qtype)
	binary.BigEndian.PutUint16(tail[2:4], 1) // IN
	buf = append(buf, tail[:]...)
	return buf, nil
}

func exchangeDNSUDP(ctx context.Context, addr string, pkt []byte, timeout time.Duration) ([]byte, bool, error) {
	dialer := &net.Dialer{Timeout: timeout}
	conn, err := dialer.DialContext(ctx, "udp", addr)
	if err != nil {
		return nil, false, err
	}
	defer conn.Close()
	stopCancel := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer stopCancel()
	_ = conn.SetDeadline(time.Now().Add(timeout))
	if _, err := conn.Write(pkt); err != nil {
		if ctx.Err() != nil {
			return nil, false, ctx.Err()
		}
		return nil, false, err
	}
	buf := make([]byte, 4096)
	n, err := conn.Read(buf)
	if err != nil {
		if ctx.Err() != nil {
			return nil, false, ctx.Err()
		}
		return nil, false, err
	}
	return buf[:n], false, nil
}

func exchangeDNSTCP(ctx context.Context, addr string, pkt []byte, timeout time.Duration) ([]byte, error) {
	dialer := &net.Dialer{Timeout: timeout}
	conn, err := dialer.DialContext(ctx, "tcp", addr)
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	stopCancel := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer stopCancel()
	_ = conn.SetDeadline(time.Now().Add(timeout))
	var lenBuf [2]byte
	binary.BigEndian.PutUint16(lenBuf[:], uint16(len(pkt)))
	if _, err := conn.Write(lenBuf[:]); err != nil {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		return nil, err
	}
	if _, err := conn.Write(pkt); err != nil {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		return nil, err
	}
	if _, err := io.ReadFull(conn, lenBuf[:]); err != nil {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		return nil, err
	}
	respLen := int(binary.BigEndian.Uint16(lenBuf[:]))
	if respLen < 12 || respLen > 65535 {
		return nil, errors.New("TCP DNS 响应长度异常")
	}
	resp := make([]byte, respLen)
	if _, err := io.ReadFull(conn, resp); err != nil {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		return nil, err
	}
	return resp, nil
}

type parsedDNS struct {
	rcode   uint8
	minTTL  uint32
	hasTTL  bool
	answers []string
	cnames  []string
	ips     []string
}

func parseDNSResponse(msg []byte, wantID, wantQType uint16) (parsedDNS, error) {
	var out parsedDNS
	if len(msg) < 12 {
		return out, errors.New("DNS 响应包过短")
	}
	id := binary.BigEndian.Uint16(msg[0:2])
	if id != wantID {
		return out, errors.New("DNS 事务 ID 不匹配")
	}
	flags := binary.BigEndian.Uint16(msg[2:4])
	if (flags & 0x8000) == 0 {
		return out, errors.New("非 DNS 响应包")
	}
	out.rcode = uint8(flags & 0x000F)
	qdCount := int(binary.BigEndian.Uint16(msg[4:6]))
	anCount := int(binary.BigEndian.Uint16(msg[6:8]))
	if qdCount > 32 || anCount > 256 {
		return out, errors.New("DNS 记录数超出安全限制")
	}

	off := 12
	for i := 0; i < qdCount; i++ {
		_, next, err := readDNSName(msg, off)
		if err != nil {
			return out, err
		}
		if next+4 > len(msg) {
			return out, errors.New("DNS 问题段越界")
		}
		off = next + 4
	}

	for i := 0; i < anCount; i++ {
		_, next, err := readDNSName(msg, off)
		if err != nil {
			return out, err
		}
		if next+10 > len(msg) {
			return out, errors.New("DNS 应答段越界")
		}
		rtype := binary.BigEndian.Uint16(msg[next : next+2])
		ttl := binary.BigEndian.Uint32(msg[next+4 : next+8])
		rdLen := int(binary.BigEndian.Uint16(msg[next+8 : next+10]))
		rdataStart := next + 10
		rdataEnd := rdataStart + rdLen
		if rdataEnd > len(msg) {
			return out, errors.New("DNS RDATA 越界")
		}
		rdata := msg[rdataStart:rdataEnd]
		off = rdataEnd

		if !out.hasTTL || ttl < out.minTTL {
			out.minTTL = ttl
			out.hasTTL = true
		}

		switch rtype {
		case 1: // A
			if rdLen == 4 {
				ip := net.IPv4(rdata[0], rdata[1], rdata[2], rdata[3]).String()
				out.ips = append(out.ips, ip)
				out.answers = append(out.answers, ip)
			}
		case 28: // AAAA
			if rdLen == 16 {
				ip := net.IP(rdata).String()
				out.ips = append(out.ips, ip)
				out.answers = append(out.answers, ip)
			}
		case 5: // CNAME
			name, _, err := readDNSName(msg, rdataStart)
			if err == nil && name != "" {
				safe := SanitizeText(name, 253)
				out.cnames = append(out.cnames, safe)
				if wantQType == 5 {
					out.answers = append(out.answers, safe)
				}
			}
		case 2, 12: // NS, PTR
			name, _, err := readDNSName(msg, rdataStart)
			if err == nil && name != "" {
				out.answers = append(out.answers, SanitizeText(name, 253))
			}
		case 15: // MX
			if rdLen >= 3 {
				pref := binary.BigEndian.Uint16(rdata[0:2])
				name, _, err := readDNSName(msg, rdataStart+2)
				if err == nil && name != "" {
					out.answers = append(out.answers, fmt.Sprintf("%d %s", pref, SanitizeText(name, 253)))
				}
			}
		case 16: // TXT
			var parts []string
			pos := 0
			for pos < len(rdata) {
				slen := int(rdata[pos])
				pos++
				if pos+slen > len(rdata) {
					break
				}
				parts = append(parts, string(rdata[pos:pos+slen]))
				pos += slen
			}
			if len(parts) > 0 {
				out.answers = append(out.answers, SanitizeText(strings.Join(parts, ""), 160))
			}
		}
	}
	return out, nil
}

// readDNSName 读取 RFC 1035 域名（含压缩指针），内置 16 跳防循环保护。
func readDNSName(msg []byte, start int) (name string, next int, err error) {
	const maxJumps = 16
	var labels []string
	off := start
	jumped := false
	jumps := 0
	for {
		if off < 0 || off >= len(msg) {
			return "", 0, errors.New("DNS 域名越界")
		}
		b := msg[off]
		if b == 0 {
			if !jumped {
				next = off + 1
			}
			break
		}
		if (b & 0xC0) == 0xC0 {
			if off+1 >= len(msg) {
				return "", 0, errors.New("DNS 指针截断")
			}
			ptr := int(binary.BigEndian.Uint16(msg[off:off+2]) & 0x3FFF)
			if !jumped {
				next = off + 2
				jumped = true
			}
			off = ptr
			jumps++
			if jumps > maxJumps {
				return "", 0, errors.New("DNS 压缩指针循环")
			}
			continue
		}
		if (b & 0xC0) != 0 {
			return "", 0, errors.New("DNS 标签类型无效")
		}
		l := int(b)
		off++
		if off+l > len(msg) {
			return "", 0, errors.New("DNS 标签越界")
		}
		labels = append(labels, string(msg[off:off+l]))
		off += l
		if len(labels) > 128 {
			return "", 0, errors.New("DNS 域名过长")
		}
	}
	return strings.Join(labels, "."), next, nil
}
