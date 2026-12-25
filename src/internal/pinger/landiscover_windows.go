//go:build windows

package pinger

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"time"
	"unsafe"
)

var (
	procSendARP          = iphlpapi.NewProc("SendARP")
	procGetIpNetTable    = iphlpapi.NewProc("GetIpNetTable")
	procGetNetworkParams = iphlpapi.NewProc("GetNetworkParams")
	procGetIpForwardTbl  = iphlpapi.NewProc("GetIpForwardTable")
)

// DiscoverOptions 控制内网设备识别行为。
type DiscoverOptions struct {
	UseICMP     bool
	UseARP      bool
	UseNetBIOS  bool
	UsePTR      bool
	UsePortHint bool
	Concurrency int
	Timeout     time.Duration
}

// LANDevice 保存单个内网设备的识别结果。
type LANDevice struct {
	IP        string
	Online    bool
	RTTMs     float64
	MAC       string
	Vendor    string
	Hostname  string // NetBIOS / PTR
	Workgroup string
	IsGateway bool
	DevType   string
	OpenPorts []int
	Source    string // e.g. "ICMP+ARP" / "ARP"
}

// LocalLANSubnets 返回本机当前活跃的私有 IPv4 网段（如 192.168.1.0/24）。
func LocalLANSubnets() []string {
	ifaces, err := net.Interfaces()
	if err != nil {
		return nil
	}
	var out []string
	seen := make(map[string]struct{})
	for _, iface := range ifaces {
		if iface.Flags&net.FlagUp == 0 || iface.Flags&net.FlagLoopback != 0 {
			continue
		}
		addrs, err := iface.Addrs()
		if err != nil {
			continue
		}
		for _, a := range addrs {
			ipNet, ok := a.(*net.IPNet)
			if !ok {
				continue
			}
			ip4 := ipNet.IP.To4()
			if ip4 == nil || !ip4.IsPrivate() {
				continue
			}
			ones, bits := ipNet.Mask.Size()
			if bits != 32 || ones < 16 || ones > 30 {
				continue
			}
			// 若网段大于 /24，默认提示该 IP 所在 /24，避免一键误扫 65534 台设备
			prefix := ones
			mask := ipNet.Mask
			if ones < 24 {
				prefix = 24
				mask = net.CIDRMask(24, 32)
			}
			netIP := ip4.Mask(mask)
			cidr := fmt.Sprintf("%s/%d", netIP.String(), prefix)
			if _, dup := seen[cidr]; !dup {
				seen[cidr] = struct{}{}
				out = append(out, cidr)
			}
		}
	}
	return out
}

// SystemDNSServers 通过 Windows iphlpapi.GetNetworkParams 获取当前系统 DNS 服务器列表。
func SystemDNSServers() []DNSServer {
	var size uint32 = 15000
	buf := make([]byte, size)
	r, _, _ := procGetNetworkParams.Call(uintptr(unsafe.Pointer(&buf[0])), uintptr(unsafe.Pointer(&size)))
	if r == 111 { // ERROR_BUFFER_OVERFLOW
		if size > 1<<20 {
			return nil
		}
		buf = make([]byte, size)
		r, _, _ = procGetNetworkParams.Call(uintptr(unsafe.Pointer(&buf[0])), uintptr(unsafe.Pointer(&size)))
	}
	runtime.KeepAlive(buf)
	if r != 0 || len(buf) < 400 {
		return nil
	}
	// FIXED_INFO (x64):
	//   HostName[132], DomainName[132], pad(0), CurrentDnsServer ptr(264..272),
	//   DnsServerList IP_ADDR_STRING: Next ptr(272..280), IpAddress[16](280..296)
	var out []DNSServer
	seen := make(map[string]struct{})
	addAddr := func(ipStr string) {
		ipStr = strings.TrimSpace(ipStr)
		if ip := net.ParseIP(ipStr); ip != nil && !ip.IsUnspecified() {
			addr := net.JoinHostPort(ip.String(), "53")
			if _, dup := seen[addr]; !dup {
				seen[addr] = struct{}{}
				out = append(out, DNSServer{Addr: addr, Name: "系统 DNS"})
			}
		}
	}
	cString := func(b []byte) string {
		if i := bytes.IndexByte(b, 0); i >= 0 {
			return string(b[:i])
		}
		return string(b)
	}
	// 解析链表首节点（内嵌在 buf 中）
	first := cString(buf[280:296])
	addAddr(first)
	nextPtr := *(*uintptr)(unsafe.Pointer(&buf[272]))
	// 仅在 nextPtr 指向 buf 地址范围内时安全遍历，防止野指针
	base := uintptr(unsafe.Pointer(&buf[0]))
	end := base + uintptr(len(buf))
	for guard := 0; nextPtr != 0 && guard < 16; guard++ {
		if nextPtr < base || nextPtr+24 > end {
			break
		}
		rel := nextPtr - base
		addAddr(cString(buf[rel+8 : rel+24]))
		nextPtr = *(*uintptr)(unsafe.Pointer(&buf[rel]))
	}
	return out
}

// DefaultGateways 通过 GetIpForwardTable 获取 IPv4 默认网关集合。
func DefaultGateways() map[string]bool {
	out := make(map[string]bool)
	var size uint32 = 4096
	buf := make([]byte, size)
	r, _, _ := procGetIpForwardTbl.Call(uintptr(unsafe.Pointer(&buf[0])), uintptr(unsafe.Pointer(&size)), 0)
	if r == 122 { // ERROR_INSUFFICIENT_BUFFER
		if size > 2<<20 {
			return out
		}
		buf = make([]byte, size)
		r, _, _ = procGetIpForwardTbl.Call(uintptr(unsafe.Pointer(&buf[0])), uintptr(unsafe.Pointer(&size)), 0)
	}
	runtime.KeepAlive(buf)
	if r != 0 || len(buf) < 4 {
		return out
	}
	num := int(binary.LittleEndian.Uint32(buf[0:4]))
	// MIB_IPFORWARDROW size = 56 bytes (14 x uint32): Dest(0), Mask(4), Policy(8), NextHop(12)
	const rowSize = 56
	if num < 0 || 4+num*rowSize > len(buf) {
		return out
	}
	for i := 0; i < num; i++ {
		off := 4 + i*rowSize
		dest := binary.LittleEndian.Uint32(buf[off : off+4])
		mask := binary.LittleEndian.Uint32(buf[off+4 : off+8])
		if dest == 0 && mask == 0 {
			var b [4]byte
			copy(b[:], buf[off+12:off+16])
			gw := net.IPv4(b[0], b[1], b[2], b[3])
			if !gw.IsUnspecified() {
				out[gw.String()] = true
			}
		}
	}
	return out
}

// SendARP 通过原生 Windows iphlpapi.SendARP 获取局域网 IPv4 设备的 MAC 地址（无需管理员权限）。
func SendARP(ip net.IP) (string, error) {
	ip4 := ip.To4()
	if ip4 == nil {
		return "", errors.New("仅支持 IPv4 ARP")
	}
	dst := binary.LittleEndian.Uint32(ip4)
	var mac [8]byte
	macLen := uint32(6)
	r, _, _ := procSendARP.Call(
		uintptr(dst),
		0,
		uintptr(unsafe.Pointer(&mac[0])),
		uintptr(unsafe.Pointer(&macLen)),
	)
	runtime.KeepAlive(mac)
	runtime.KeepAlive(macLen)
	if r != 0 || macLen < 6 {
		return "", fmt.Errorf("SendARP 错误 (%d)", r)
	}
	hw := net.HardwareAddr(mac[:6])
	if isZeroOrBroadcastMAC(hw) {
		return "", errors.New("无效 MAC")
	}
	return strings.ToUpper(hw.String()), nil
}

// GetARPCache 读取 Windows 当前 ARP 缓存表。
func GetARPCache() map[string]string {
	out := make(map[string]string)
	var size uint32 = 8192
	buf := make([]byte, size)
	r, _, _ := procGetIpNetTable.Call(uintptr(unsafe.Pointer(&buf[0])), uintptr(unsafe.Pointer(&size)), 0)
	if r == 122 {
		if size > 2<<20 {
			return out
		}
		buf = make([]byte, size)
		r, _, _ = procGetIpNetTable.Call(uintptr(unsafe.Pointer(&buf[0])), uintptr(unsafe.Pointer(&size)), 0)
	}
	runtime.KeepAlive(buf)
	if r != 0 || len(buf) < 4 {
		return out
	}
	num := int(binary.LittleEndian.Uint32(buf[0:4]))
	// MIB_IPNETROW size = 24 bytes: dwIndex(0), dwPhysAddrLen(4), bPhysAddr[8](8), dwAddr(16), dwType(20)
	const rowSize = 24
	if num < 0 || 4+num*rowSize > len(buf) {
		return out
	}
	for i := 0; i < num; i++ {
		off := 4 + i*rowSize
		physLen := int(binary.LittleEndian.Uint32(buf[off+4 : off+8]))
		rowType := binary.LittleEndian.Uint32(buf[off+20 : off+24])
		if physLen != 6 || rowType == 2 { // 2 = invalid
			continue
		}
		hw := net.HardwareAddr(buf[off+8 : off+14])
		if isZeroOrBroadcastMAC(hw) {
			continue
		}
		ip := net.IPv4(buf[off+16], buf[off+17], buf[off+18], buf[off+19]).String()
		out[ip] = strings.ToUpper(hw.String())
	}
	return out
}

func isZeroOrBroadcastMAC(hw net.HardwareAddr) bool {
	if len(hw) != 6 {
		return true
	}
	allZero, allFF := true, true
	for _, b := range hw {
		if b != 0 {
			allZero = false
		}
		if b != 0xFF {
			allFF = false
		}
	}
	return allZero || allFF
}

// buildNBSTATQuery 构造标准 NetBIOS Node Status (UDP 137) 查询包。
func buildNBSTATQuery() []byte {
	return []byte{
		0xA2, 0x48, // Transaction ID
		0x00, 0x00, // Flags
		0x00, 0x01, // Questions = 1
		0x00, 0x00, // Answer RRs
		0x00, 0x00, // Authority RRs
		0x00, 0x00, // Additional RRs
		// Encoded wildcard "*" ("CK" + 30x 'A')
		0x20,
		'C', 'K', 'A', 'A', 'A', 'A', 'A', 'A', 'A', 'A',
		'A', 'A', 'A', 'A', 'A', 'A', 'A', 'A', 'A', 'A',
		'A', 'A', 'A', 'A', 'A', 'A', 'A', 'A', 'A', 'A',
		'A', 'A',
		0x00,       // End of name
		0x00, 0x21, // Type: NBSTAT
		0x00, 0x01, // Class: IN
	}
}

// parseNBSTATResponse 解析 NetBIOS Node Status 响应，提取主机名、工作组与 Unit ID (MAC)。
func parseNBSTATResponse(resp []byte) (hostname, workgroup, mac string) {
	if len(resp) < 57 {
		return "", "", ""
	}
	// Skip 12-byte header, skip encoded name (starts at 12)
	off := 12
	for off < len(resp) {
		l := int(resp[off])
		off++
		if l == 0 {
			break
		}
		if (l & 0xC0) == 0xC0 {
			off++
			break
		}
		off += l
	}
	// Skip Type(2) + Class(2) + TTL(4) + DataLen(2) = 10 bytes
	if off+10 >= len(resp) {
		return "", "", ""
	}
	rdLen := int(binary.BigEndian.Uint16(resp[off+8 : off+10]))
	off += 10
	if off+1 > len(resp) || off+rdLen > len(resp) {
		return "", "", ""
	}
	numNames := int(resp[off])
	off++
	if numNames > 64 {
		numNames = 64
	}
	for i := 0; i < numNames; i++ {
		if off+18 > len(resp) {
			return hostname, workgroup, mac
		}
		rawName := strings.TrimSpace(string(resp[off : off+15]))
		suffix := resp[off+15]
		flags := binary.BigEndian.Uint16(resp[off+16 : off+18])
		off += 18
		isGroup := (flags & 0x8000) != 0
		safe := SanitizeText(rawName, 32)
		if safe == "" {
			continue
		}
		if !isGroup && (suffix == 0x00 || suffix == 0x20) && hostname == "" {
			hostname = safe
		} else if isGroup && suffix == 0x00 && workgroup == "" {
			workgroup = safe
		}
	}
	// 后随 6 字节 Unit ID 通常即设备 MAC 地址
	if off+6 <= len(resp) {
		hw := net.HardwareAddr(resp[off : off+6])
		if !isZeroOrBroadcastMAC(hw) {
			mac = strings.ToUpper(hw.String())
		}
	}
	return hostname, workgroup, mac
}

// QueryNetBIOSName 查询局域网设备的 NetBIOS 主机名、工作组与 MAC（UDP 137）。
func QueryNetBIOSName(ctx context.Context, ip net.IP, timeout time.Duration) (hostname, workgroup, mac string, err error) {
	ip4 := ip.To4()
	if ip4 == nil {
		return "", "", "", errors.New("仅支持 IPv4 NetBIOS")
	}
	dialer := &net.Dialer{Timeout: timeout}
	conn, err := dialer.DialContext(ctx, "udp", net.JoinHostPort(ip4.String(), "137"))
	if err != nil {
		return "", "", "", err
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(timeout))
	if _, err := conn.Write(buildNBSTATQuery()); err != nil {
		return "", "", "", err
	}
	buf := make([]byte, 1500)
	n, err := conn.Read(buf)
	if err != nil {
		return "", "", "", err
	}
	h, g, m := parseNBSTATResponse(buf[:n])
	return h, g, m, nil
}

var fingerprintPorts = []int{22, 23, 80, 443, 445, 554, 3389, 8000, 8080, 9100}

// DiscoverLAN 并发执行内网设备发现与辅助识别（ICMP / ARP / MAC厂商 / NetBIOS / PTR / 常用端口指纹）。
func DiscoverLAN(ctx context.Context, ips []net.IP, opts DiscoverOptions, onDevice func(LANDevice)) error {
	if opts.Concurrency < 1 {
		opts.Concurrency = 1
	}
	if opts.Concurrency > 256 {
		opts.Concurrency = 256
	}
	if opts.Concurrency > len(ips) && len(ips) > 0 {
		opts.Concurrency = len(ips)
	}
	if opts.Timeout <= 0 {
		opts.Timeout = 450 * time.Millisecond
	}
	if len(ips) == 0 {
		return nil
	}

	gateways := DefaultGateways()
	arpCache := map[string]string{}
	if opts.UseARP {
		arpCache = GetARPCache()
	}

	jobs := make(chan net.IP, opts.Concurrency*2)
	var wg sync.WaitGroup
	for i := 0; i < opts.Concurrency; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for ip := range jobs {
				if ctx.Err() != nil {
					return
				}
				dev := discoverOneDevice(ctx, ip, opts, gateways, arpCache)
				if onDevice != nil && ctx.Err() == nil {
					onDevice(dev)
				}
			}
		}()
	}

sendLoop:
	for _, ip := range ips {
		select {
		case <-ctx.Done():
			break sendLoop
		case jobs <- ip:
		}
	}
	close(jobs)
	wg.Wait()
	return ctx.Err()
}

func discoverOneDevice(ctx context.Context, ip net.IP, opts DiscoverOptions, gateways map[string]bool, arpCache map[string]string) LANDevice {
	ipStr := ip.String()
	dev := LANDevice{
		IP:        ipStr,
		IsGateway: gateways[ipStr],
	}
	var sources []string

	// 1. ICMP 探测（若启用）
	if opts.UseICMP {
		if sess, err := newICMPSession(ip, 32); err == nil {
			rtt, _, _, perr := sess.Ping(ip, 1, opts.Timeout)
			sess.Close()
			if perr == nil {
				dev.Online = true
				dev.RTTMs = float64(rtt) / float64(time.Millisecond)
				sources = append(sources, "ICMP")
			}
		}
	}

	// 2. ARP / MAC 地址解析（可发现禁 ping 的同网段主机！）
	if opts.UseARP && ip.To4() != nil {
		mac, err := SendARP(ip)
		if err != nil {
			if cached, ok := arpCache[ipStr]; ok {
				mac = cached
			}
		}
		if mac != "" {
			dev.MAC = mac
			dev.Vendor = LookupVendor(mac)
			dev.Online = true
			sources = append(sources, "ARP")
		}
	}

	// 3. 若已确认在线（或未勾选 ICMP/ARP），则探测常见端口辅助识别设备类型
	if opts.UsePortHint && (dev.Online || (!opts.UseICMP && !opts.UseARP)) {
		portTO := opts.Timeout
		if portTO > 250*time.Millisecond {
			portTO = 250 * time.Millisecond
		}
		for _, p := range fingerprintPorts {
			if ctx.Err() != nil {
				break
			}
			d := &net.Dialer{Timeout: portTO}
			conn, err := d.DialContext(ctx, "tcp", net.JoinHostPort(ipStr, strconv.Itoa(p)))
			if err == nil {
				_ = conn.Close()
				dev.OpenPorts = append(dev.OpenPorts, p)
				if !dev.Online {
					dev.Online = true
					sources = append(sources, "TCP")
				}
			}
		}
	}

	if dev.Online && ctx.Err() == nil {
		// 4. NetBIOS 主机名（UDP 137）
		if opts.UseNetBIOS && ip.To4() != nil {
			nbTO := opts.Timeout
			if nbTO > 350*time.Millisecond {
				nbTO = 350 * time.Millisecond
			}
			if h, g, m, err := QueryNetBIOSName(ctx, ip, nbTO); err == nil {
				if h != "" {
					dev.Hostname = h
					sources = append(sources, "NBNS")
				}
				if g != "" {
					dev.Workgroup = g
				}
				if dev.MAC == "" && m != "" {
					dev.MAC = m
					dev.Vendor = LookupVendor(m)
				}
			}
		}
		// 5. PTR 反向解析（若 NetBIOS 未得到主机名或作为补充）
		if opts.UsePTR && dev.Hostname == "" && ctx.Err() == nil {
			ptrCtx, cancel := context.WithTimeout(ctx, 500*time.Millisecond)
			names, err := net.DefaultResolver.LookupAddr(ptrCtx, ipStr)
			cancel()
			if err == nil && len(names) > 0 {
				dev.Hostname = SanitizeText(strings.TrimSuffix(names[0], "."), 128)
				sources = append(sources, "PTR")
			}
		}
		dev.Source = strings.Join(sources, "+")
		dev.DevType = GuessDeviceType(dev.IsGateway, dev.Vendor, dev.Hostname, dev.OpenPorts)
	}
	return dev
}

// ExpandIPv4TargetsToIPs 将 CIDR 或 IP 段表达式解析为 IP 列表（用于内网设备扫描）。
func ExpandIPv4TargetsToIPs(expr string, maxCount int) ([]net.IP, error) {
	if maxCount <= 0 {
		maxCount = 1024
	}
	res := ParseTargetsText(expr, maxCount, true)
	if len(res.Targets) == 0 {
		return nil, errors.New("未解析到有效的网段或 IP 地址（例如 192.168.1.0/24 或 192.168.1.1-50）")
	}
	var out []net.IP
	for _, t := range res.Targets {
		if ip := net.ParseIP(t.Host); ip != nil && ip.To4() != nil {
			out = append(out, ip.To4())
		}
	}
	if len(out) == 0 {
		return nil, errors.New("内网设备识别目前仅支持 IPv4 地址或网段（如 192.168.1.0/24）")
	}
	return out, nil
}
