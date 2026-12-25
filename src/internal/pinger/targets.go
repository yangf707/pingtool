package pinger

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"net/url"
	"strconv"
	"strings"
)

const (
	DefaultMaxExpandedTargets = 1024
	maxTargetLineLen          = 512
	maxHostLen                = 253
	maxAliasLen               = 128
)

// ValidateHost 校验主机名或 IP 地址安全性，阻止空格、控制字符、前导连字符及命令行元字符。
func ValidateHost(host string) (string, error) {
	h := strings.TrimSpace(host)
	h = strings.TrimPrefix(h, "[")
	h = strings.TrimSuffix(h, "]")
	if h == "" {
		return "", errors.New("缺少主机名")
	}
	if len(h) > maxHostLen {
		return "", errors.New("主机名过长")
	}
	// IP 字面量（含 IPv6 带 zone 剥离后的合法性检查）直接放行
	if ip := net.ParseIP(h); ip != nil {
		return h, nil
	}
	// 域名/主机名仅允许 ASCII 字母、数字、点、连字符、下划线（不以 '-' 开头）
	if strings.HasPrefix(h, "-") {
		return "", fmt.Errorf("%s: 主机名不能以连字符开头", h)
	}
	for i := 0; i < len(h); i++ {
		c := h[i]
		ok := (c >= 'a' && c <= 'z') ||
			(c >= 'A' && c <= 'Z') ||
			(c >= '0' && c <= '9') ||
			c == '.' || c == '-' || c == '_'
		if !ok {
			return "", fmt.Errorf("%s: 主机名包含非法字符", h)
		}
	}
	return h, nil
}

// SanitizeText 移除控制字符（保留常规可见字符）并限制最大长度（按 rune 截断）。
func SanitizeText(s string, maxRunes int) string {
	var b strings.Builder
	cnt := 0
	for _, r := range s {
		if r < 32 || r == 127 {
			continue
		}
		b.WriteRune(r)
		cnt++
		if maxRunes > 0 && cnt >= maxRunes {
			break
		}
	}
	return strings.TrimSpace(b.String())
}

// ParseResult 保存批量目标解析结果。
type ParseResult struct {
	Targets    []Target
	Invalid    []string
	Warnings   []string
	Duplicates int
	Expanded   int
}

// ParseTarget 解析单行目标（不含展开）。支持：
//
//	192.168.1.1 / example.com / [::1] / icmp://host
//	192.168.1.1:22 / example.com:443 / [::1]:443 / tcp://host:port
//	http://example.com / https://example.com/health
//	支持行尾备注：223.5.5.5 # 阿里DNS
func ParseTarget(line string) (Target, error) {
	clean, alias := splitInlineAlias(line)
	if clean == "" {
		return Target{}, errors.New("空的目标")
	}
	t, err := parseSingleTarget(clean)
	if err != nil {
		return Target{}, err
	}
	t.Alias = SanitizeText(alias, maxAliasLen)
	return t, nil
}

// splitInlineAlias 提取行尾 # 备注。对 HTTP(S) URL 仅在空白后的 # 才视为备注，避免误截 URL fragment。
func splitInlineAlias(raw string) (target string, alias string) {
	line := strings.TrimSpace(raw)
	if len(line) > maxTargetLineLen {
		line = line[:maxTargetLineLen]
	}
	if line == "" || strings.HasPrefix(line, "#") {
		return "", ""
	}
	lower := strings.ToLower(line)
	isHTTP := strings.HasPrefix(lower, "http://") || strings.HasPrefix(lower, "https://")
	if isHTTP {
		for i := 0; i < len(line); i++ {
			if line[i] == '#' && i > 0 && (line[i-1] == ' ' || line[i-1] == '\t') {
				return strings.TrimSpace(line[:i]), strings.TrimSpace(line[i+1:])
			}
		}
		return line, ""
	}
	if idx := strings.Index(line, "#"); idx >= 0 {
		return strings.TrimSpace(line[:idx]), strings.TrimSpace(line[idx+1:])
	}
	return line, ""
}

func parseSingleTarget(clean string) (Target, error) {
	raw := strings.TrimSpace(clean)
	if raw == "" {
		return Target{}, errors.New("空的目标")
	}

	lower := strings.ToLower(raw)
	if strings.HasPrefix(lower, "http://") || strings.HasPrefix(lower, "https://") {
		u, err := url.Parse(raw)
		if err != nil || u.Host == "" {
			return Target{}, fmt.Errorf("%s: URL 无效", raw)
		}
		host, herr := ValidateHost(u.Hostname())
		if herr != nil {
			return Target{}, fmt.Errorf("%s: %v", raw, herr)
		}
		if strings.ContainsAny(raw, "\r\n") {
			return Target{}, fmt.Errorf("%s: URL 包含非法换行符", raw)
		}
		useTLS := strings.EqualFold(u.Scheme, "https")
		port := 80
		if useTLS {
			port = 443
		}
		if ps := u.Port(); ps != "" {
			p, err := parsePort(ps)
			if err != nil {
				return Target{}, err
			}
			port = p
		}
		return Target{
			Raw:    raw,
			Host:   host,
			Port:   port,
			Kind:   KindHTTP,
			URL:    u.String(),
			UseTLS: useTLS,
		}, nil
	}

	kind := KindICMP
	kindSet := false
	rest := raw
	if strings.HasPrefix(lower, "tcp://") {
		kind = KindTCP
		kindSet = true
		rest = rest[len("tcp://"):]
	} else if strings.HasPrefix(lower, "icmp://") {
		kind = KindICMP
		kindSet = true
		rest = rest[len("icmp://"):]
	}
	rest = strings.TrimSpace(rest)
	if rest == "" {
		return Target{}, errors.New("缺少主机名")
	}

	// 带方括号的 IPv6 字面量。
	if strings.HasPrefix(rest, "[") && strings.HasSuffix(rest, "]") {
		host, herr := ValidateHost(strings.TrimSuffix(strings.TrimPrefix(rest, "["), "]"))
		if herr != nil {
			return Target{}, herr
		}
		if kindSet && kind == KindTCP {
			return Target{}, fmt.Errorf("%s: TCP 模式需要有效端口 (1-65535)", raw)
		}
		return Target{Raw: raw, Host: host, Kind: KindICMP}, nil
	}

	// 裸 IPv6（包含多个冒号）直接作为 ICMP 目标。
	if ip := net.ParseIP(rest); ip != nil && strings.Count(rest, ":") > 1 {
		if kindSet && kind == KindTCP {
			return Target{}, fmt.Errorf("%s: TCP 模式需要有效端口 (1-65535)", raw)
		}
		return Target{Raw: raw, Host: rest, Kind: KindICMP}, nil
	}

	if host, portStr, err := net.SplitHostPort(rest); err == nil {
		cleanHost, herr := ValidateHost(host)
		if herr != nil {
			return Target{}, herr
		}
		port, err := parsePort(portStr)
		if err != nil {
			return Target{}, err
		}
		if kindSet && kind == KindICMP {
			return Target{}, fmt.Errorf("%s: ICMP 模式不支持端口", raw)
		}
		return Target{Raw: raw, Host: cleanHost, Port: port, Kind: KindTCP}, nil
	}

	// 没有端口。
	if kindSet && kind == KindTCP {
		return Target{}, fmt.Errorf("%s: TCP 模式需要有效端口 (1-65535)", raw)
	}
	host, herr := ValidateHost(rest)
	if herr != nil {
		return Target{}, herr
	}
	return Target{Raw: raw, Host: host, Kind: KindICMP}, nil
}

// ParseTargetsText 解析多行目标文本，支持 CIDR、IP 段展开、备注别名与去重。
func ParseTargetsText(text string, maxExpand int, dedup bool) ParseResult {
	if maxExpand <= 0 {
		maxExpand = DefaultMaxExpandedTargets
	}
	text = strings.ReplaceAll(text, "\r\n", "\n")
	text = strings.ReplaceAll(text, "\r", "\n")
	var res ParseResult
	seen := make(map[string]struct{})

	appendTarget := func(t Target) {
		key := t.Key()
		if dedup {
			if _, ok := seen[key]; ok {
				res.Duplicates++
				return
			}
			seen[key] = struct{}{}
		}
		res.Targets = append(res.Targets, t)
	}

	for _, raw := range strings.Split(text, "\n") {
		clean, alias := splitInlineAlias(raw)
		if clean == "" {
			continue
		}
		safeAlias := SanitizeText(alias, maxAliasLen)
		// 尝试 CIDR 或 IPv4 段展开
		expanded, matched, warn, err := tryExpandLine(clean, safeAlias, maxExpand-len(res.Targets))
		if matched {
			if err != nil {
				res.Invalid = append(res.Invalid, clean+" ("+err.Error()+")")
				continue
			}
			if warn != "" {
				res.Warnings = append(res.Warnings, warn)
			}
			res.Expanded += len(expanded)
			for _, t := range expanded {
				appendTarget(t)
			}
			continue
		}
		t, err := parseSingleTarget(clean)
		if err != nil {
			res.Invalid = append(res.Invalid, clean)
			continue
		}
		t.Alias = SanitizeText(alias, maxAliasLen)
		appendTarget(t)
	}
	return res
}

// ExpandTargetsText 将文本中的 CIDR/IP 段展开为显式目标列表（保留备注）。
func ExpandTargetsText(text string, maxExpand int) (string, ParseResult) {
	res := ParseTargetsText(text, maxExpand, true)
	var b strings.Builder
	for i, t := range res.Targets {
		if i > 0 {
			b.WriteString("\n")
		}
		b.WriteString(t.InputLine())
	}
	return b.String(), res
}

// InputLine 返回可重新导入的单行文本格式（含备注）。
func (t Target) InputLine() string {
	s := t.Label()
	if t.Kind == KindHTTP && t.URL != "" {
		s = t.URL
	}
	if t.Alias != "" {
		return s + " # " + t.Alias
	}
	return s
}

func (t Target) Key() string {
	if t.Kind == KindHTTP {
		return "HTTP:" + strings.ToLower(t.URL)
	}
	if t.Kind == KindTCP {
		return "TCP:" + strings.ToLower(t.Host) + ":" + strconv.Itoa(t.Port)
	}
	return "ICMP:" + strings.ToLower(t.Host)
}

func tryExpandLine(clean, alias string, remaining int) (targets []Target, matched bool, warn string, err error) {
	lower := strings.ToLower(clean)
	if strings.HasPrefix(lower, "http://") || strings.HasPrefix(lower, "https://") {
		return nil, false, "", nil
	}
	kind := KindICMP
	kindSet := false
	rest := clean
	if strings.HasPrefix(lower, "tcp://") {
		kind = KindTCP
		kindSet = true
		rest = strings.TrimSpace(rest[len("tcp://"):])
	} else if strings.HasPrefix(lower, "icmp://") {
		kind = KindICMP
		kindSet = true
		rest = strings.TrimSpace(rest[len("icmp://"):])
	}

	// 可选端口后缀（例如 192.168.1.0/28:443 或 192.168.1.1-20:22）
	port := 0
	hostExpr := rest
	if idx := strings.LastIndex(rest, ":"); idx > 0 && !strings.Contains(rest[:idx], ":") {
		pStr := strings.TrimSpace(rest[idx+1:])
		if p, perr := strconv.Atoi(pStr); perr == nil {
			if p < 1 || p > 65535 {
				return nil, true, "", fmt.Errorf("端口超出范围: %d", p)
			}
			if kindSet && kind == KindICMP {
				return nil, true, "", errors.New("ICMP 模式不支持端口")
			}
			port = p
			kind = KindTCP
			hostExpr = strings.TrimSpace(rest[:idx])
		}
	}

	// CIDR: 192.168.1.0/24
	if strings.Contains(hostExpr, "/") {
		ips, w, cerr := expandIPv4CIDR(hostExpr, remaining)
		if cerr != nil {
			return nil, true, "", cerr
		}
		if kindSet && kind == KindTCP && port == 0 {
			return nil, true, "", errors.New("TCP 模式需要有效端口")
		}
		for _, ip := range ips {
			t := Target{Raw: ip, Host: ip, Port: port, Kind: kind, Alias: alias}
			targets = append(targets, t)
		}
		return targets, true, w, nil
	}

	// IPv4 Range: 192.168.1.1-20 或 192.168.1.1-192.168.1.20
	if strings.Contains(hostExpr, "-") {
		ips, matchedRange, w, rerr := expandIPv4Range(hostExpr, remaining)
		if !matchedRange {
			return nil, false, "", nil
		}
		if rerr != nil {
			return nil, true, "", rerr
		}
		if kindSet && kind == KindTCP && port == 0 {
			return nil, true, "", errors.New("TCP 模式需要有效端口")
		}
		for _, ip := range ips {
			t := Target{Raw: ip, Host: ip, Port: port, Kind: kind, Alias: alias}
			targets = append(targets, t)
		}
		return targets, true, w, nil
	}

	return nil, false, "", nil
}

func expandIPv4CIDR(expr string, limit int) ([]string, string, error) {
	ip, ipNet, err := net.ParseCIDR(strings.TrimSpace(expr))
	if err != nil {
		return nil, "", errors.New("CIDR 格式无效")
	}
	ip4 := ip.To4()
	if ip4 == nil {
		return nil, "", errors.New("目前仅支持展开 IPv4 CIDR")
	}
	ones, bits := ipNet.Mask.Size()
	if bits != 32 || ones < 16 {
		return nil, "", errors.New("CIDR 网段过大（请使用 /16 或更小网段）")
	}
	if limit <= 0 {
		return nil, fmt.Sprintf("已达展开上限，忽略 %s", expr), nil
	}
	base := binary.BigEndian.Uint32(ipNet.IP.To4())
	total := uint64(1) << uint(32-ones)
	start := uint64(base)
	end := start + total - 1
	// 对 /30 及更大网段自动跳过网络地址与广播地址
	if ones <= 30 {
		start++
		end--
	}
	warn := ""
	count := end - start + 1
	if int(count) > limit {
		end = start + uint64(limit) - 1
		warn = fmt.Sprintf("%s 已按上限截断展开前 %d 个地址", expr, limit)
	}
	out := make([]string, 0, end-start+1)
	var b [4]byte
	for cur := start; cur <= end; cur++ {
		binary.BigEndian.PutUint32(b[:], uint32(cur))
		out = append(out, net.IPv4(b[0], b[1], b[2], b[3]).String())
	}
	return out, warn, nil
}

func expandIPv4Range(expr string, limit int) ([]string, bool, string, error) {
	parts := strings.Split(expr, "-")
	if len(parts) != 2 {
		return nil, false, "", nil
	}
	left := strings.TrimSpace(parts[0])
	right := strings.TrimSpace(parts[1])
	startIP := net.ParseIP(left).To4()
	if startIP == nil {
		// 不是 IPv4 地址，可能是域名中包含连字符（如 my-server.local）
		return nil, false, "", nil
	}
	startVal := binary.BigEndian.Uint32(startIP)
	var endVal uint32
	if endIP := net.ParseIP(right).To4(); endIP != nil {
		endVal = binary.BigEndian.Uint32(endIP)
	} else if endOctet, err := strconv.Atoi(right); err == nil && endOctet >= 0 && endOctet <= 255 {
		endVal = (startVal & 0xFFFFFF00) | uint32(endOctet)
	} else {
		return nil, true, "", errors.New("IP 段结束值无效")
	}
	if endVal < startVal {
		return nil, true, "", errors.New("IP 段起始大于结束")
	}
	if limit <= 0 {
		return nil, true, fmt.Sprintf("已达展开上限，忽略 %s", expr), nil
	}
	total := uint64(endVal) - uint64(startVal) + 1
	warn := ""
	if total > uint64(limit) {
		endVal = startVal + uint32(limit) - 1
		warn = fmt.Sprintf("%s 已按上限截断展开前 %d 个地址", expr, limit)
	}
	out := make([]string, 0, uint64(endVal)-uint64(startVal)+1)
	var b [4]byte
	for cur := uint64(startVal); cur <= uint64(endVal); cur++ {
		binary.BigEndian.PutUint32(b[:], uint32(cur))
		out = append(out, net.IPv4(b[0], b[1], b[2], b[3]).String())
	}
	return out, true, warn, nil
}
