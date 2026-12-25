//go:build windows

package pinger

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"runtime"
	"strings"
	"sync"
	"syscall"
	"time"
	"unsafe"
)

var (
	iphlpapi            = syscall.NewLazyDLL("iphlpapi.dll")
	procIcmpCreateFile  = iphlpapi.NewProc("IcmpCreateFile")
	procIcmpCloseHandle = iphlpapi.NewProc("IcmpCloseHandle")
	procIcmpSendEcho    = iphlpapi.NewProc("IcmpSendEcho")
	procIcmp6CreateFile = iphlpapi.NewProc("Icmp6CreateFile")
	procIcmp6SendEcho2  = iphlpapi.NewProc("Icmp6SendEcho2")
)

const (
	defaultICMPDataSize = 32
	minICMPDataSize     = 8
	maxICMPDataSize     = 65500
	afInet6             = 23
)

type ipOptionInformation struct {
	TTL         uint8
	TOS         uint8
	Flags       uint8
	OptionsSize uint8
	OptionsData uintptr
}

type icmpEchoReply struct {
	Address       uint32
	Status        uint32
	RoundTripTime uint32
	DataSize      uint16
	Reserved      uint16
	Data          uintptr
	Options       ipOptionInformation
}

type sockaddrIn6 struct {
	Family   uint16
	Port     uint16
	FlowInfo uint32
	Addr     [16]byte
	ScopeID  uint32
}

type icmpSession struct {
	mu     sync.Mutex
	handle syscall.Handle
	ipv6   bool
	data   []byte
}

func newICMPSession(ip net.IP, payloadSize int) (*icmpSession, error) {
	if payloadSize <= 0 {
		payloadSize = defaultICMPDataSize
	}
	if payloadSize < minICMPDataSize {
		payloadSize = minICMPDataSize
	}
	if payloadSize > maxICMPDataSize {
		payloadSize = maxICMPDataSize
	}
	s := &icmpSession{data: make([]byte, payloadSize)}
	for i := range s.data {
		s.data[i] = byte('a' + (i % 23))
	}
	if ip.To4() != nil {
		h, _, err := procIcmpCreateFile.Call()
		if h == 0 || h == uintptr(syscall.InvalidHandle) {
			if err == nil {
				err = errors.New("IcmpCreateFile 失败")
			}
			return nil, err
		}
		s.handle = syscall.Handle(h)
		s.ipv6 = false
		return s, nil
	}
	if ip.To16() == nil {
		return nil, errors.New("无效的 IP 地址")
	}
	h, _, err := procIcmp6CreateFile.Call()
	if h == 0 || h == uintptr(syscall.InvalidHandle) {
		if err == nil {
			err = errors.New("Icmp6CreateFile 失败")
		}
		return nil, err
	}
	s.handle = syscall.Handle(h)
	s.ipv6 = true
	return s, nil
}

func (s *icmpSession) Close() {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.handle != 0 {
		procIcmpCloseHandle.Call(uintptr(s.handle))
		s.handle = 0
	}
}

func (s *icmpSession) Ping(ip net.IP, seq int, timeout time.Duration) (time.Duration, int, int, error) {
	rtt, ttl, n, _, err := s.pingWithTTL(ip, timeout, 0)
	return rtt, ttl, n, err
}

func (s *icmpSession) pingWithTTL(ip net.IP, timeout time.Duration, reqTTL uint8) (time.Duration, int, int, net.IP, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.handle == 0 {
		return 0, 0, 0, nil, errors.New("ICMP 会话已关闭")
	}
	ms := timeout.Milliseconds()
	if ms < 1 {
		ms = 1
	} else if ms > 600000 {
		ms = 600000
	}
	if len(s.data) == 0 {
		return 0, 0, 0, nil, errors.New("ICMP 负载无效")
	}
	if s.ipv6 {
		return s.ping6(ip, uint32(ms), reqTTL)
	}
	return s.ping4(ip, uint32(ms), reqTTL)
}

func (s *icmpSession) ping4(ip net.IP, timeoutMs uint32, reqTTL uint8) (time.Duration, int, int, net.IP, error) {
	ip4 := ip.To4()
	if ip4 == nil {
		return 0, 0, 0, nil, errors.New("目标地址无效")
	}
	dst := binary.LittleEndian.Uint32(ip4)

	var optPtr uintptr
	var opts ipOptionInformation
	if reqTTL > 0 {
		opts.TTL = reqTTL
		optPtr = uintptr(unsafe.Pointer(&opts))
	}

	bufLen := len(s.data) + 128
	if bufLen < 512 {
		bufLen = 512
	}
	replyBuf := make([]byte, bufLen)

	start := time.Now()
	r1, _, e1 := procIcmpSendEcho.Call(
		uintptr(s.handle),
		uintptr(dst),
		uintptr(unsafe.Pointer(&s.data[0])),
		uintptr(len(s.data)),
		optPtr,
		uintptr(unsafe.Pointer(&replyBuf[0])),
		uintptr(len(replyBuf)),
		uintptr(timeoutMs),
	)
	elapsed := time.Since(start)
	runtime.KeepAlive(opts)
	runtime.KeepAlive(s.data)
	runtime.KeepAlive(replyBuf)

	if len(replyBuf) < int(unsafe.Sizeof(icmpEchoReply{})) {
		return 0, 0, 0, nil, errors.New("ICMP 响应缓冲异常")
	}
	reply := (*icmpEchoReply)(unsafe.Pointer(&replyBuf[0]))
	var responder net.IP
	if reply.Address != 0 {
		var addrB [4]byte
		binary.LittleEndian.PutUint32(addrB[:], reply.Address)
		responder = net.IPv4(addrB[0], addrB[1], addrB[2], addrB[3])
	}
	if r1 == 0 {
		code := uint32(errnoValue(e1))
		if reply.Status != 0 {
			code = reply.Status
		}
		if code == 11013 || code == 11014 {
			rtt := time.Duration(reply.RoundTripTime) * time.Millisecond
			if rtt <= 0 {
				rtt = elapsed
			}
			return rtt, int(reply.Options.TTL), 0, responder, errors.New(statusText(code))
		}
		return 0, 0, 0, responder, errors.New(statusText(code))
	}
	if reply.Status != 0 {
		rtt := time.Duration(reply.RoundTripTime) * time.Millisecond
		if rtt <= 0 {
			rtt = elapsed
		}
		return rtt, int(reply.Options.TTL), 0, responder, errors.New(statusText(reply.Status))
	}

	rtt := time.Duration(reply.RoundTripTime) * time.Millisecond
	if rtt <= 0 {
		rtt = elapsed
	}
	ttl := int(reply.Options.TTL)
	n := int(reply.DataSize)
	if n <= 0 || n > len(s.data) {
		n = len(s.data)
	}
	return rtt, ttl, n, responder, nil
}

func (s *icmpSession) ping6(ip net.IP, timeoutMs uint32, reqTTL uint8) (time.Duration, int, int, net.IP, error) {
	ip16 := ip.To16()
	if ip16 == nil {
		return 0, 0, 0, nil, errors.New("目标地址无效")
	}
	var src, dst sockaddrIn6
	src.Family = afInet6
	dst.Family = afInet6
	copy(dst.Addr[:], ip16)

	var optPtr uintptr
	var opts ipOptionInformation
	if reqTTL > 0 {
		opts.TTL = reqTTL
		optPtr = uintptr(unsafe.Pointer(&opts))
	}

	bufLen := len(s.data) + 256
	if bufLen < 1024 {
		bufLen = 1024
	}
	replyBuf := make([]byte, bufLen)

	start := time.Now()
	r1, _, e1 := procIcmp6SendEcho2.Call(
		uintptr(s.handle),
		0,
		0,
		0,
		uintptr(unsafe.Pointer(&src)),
		uintptr(unsafe.Pointer(&dst)),
		uintptr(unsafe.Pointer(&s.data[0])),
		uintptr(len(s.data)),
		optPtr,
		uintptr(unsafe.Pointer(&replyBuf[0])),
		uintptr(len(replyBuf)),
		uintptr(timeoutMs),
	)
	elapsed := time.Since(start)
	runtime.KeepAlive(src)
	runtime.KeepAlive(dst)
	runtime.KeepAlive(opts)
	runtime.KeepAlive(s.data)
	runtime.KeepAlive(replyBuf)

	// ICMPV6_ECHO_REPLY layout (Ipexport.h uses #pragma pack(1) for IPV6_ADDRESS_EX):
	//   sin6_port (0..2), sin6_flowinfo (2..6), sin6_addr (6..22), sin6_scope_id (22..26), pad (26..28)
	//   ULONG Status (offset 28..32), unsigned int RoundTripTime (offset 32..36)
	if len(replyBuf) < 36 {
		return 0, 0, 0, nil, errors.New("ICMPv6 响应缓冲异常")
	}
	var responder net.IP
	ipBytes := make(net.IP, 16)
	copy(ipBytes, replyBuf[6:22])
	if !ipBytes.IsUnspecified() {
		responder = ipBytes
	}
	status := binary.LittleEndian.Uint32(replyBuf[28:32])
	rttField := binary.LittleEndian.Uint32(replyBuf[32:36])
	if r1 == 0 {
		code := uint32(errnoValue(e1))
		if status != 0 {
			code = status
		}
		if code == 11013 || code == 11014 {
			rtt := time.Duration(rttField) * time.Millisecond
			if rtt <= 0 {
				rtt = elapsed
			}
			return rtt, 0, 0, responder, errors.New(statusText(code))
		}
		return 0, 0, 0, responder, errors.New(statusText(code))
	}
	if status != 0 {
		rtt := time.Duration(rttField) * time.Millisecond
		if rtt <= 0 {
			rtt = elapsed
		}
		return rtt, 0, 0, responder, errors.New(statusText(status))
	}
	rtt := time.Duration(rttField) * time.Millisecond
	if rtt <= 0 {
		rtt = elapsed
	}
	return rtt, 64, len(s.data), responder, nil
}

// TraceOptions 控制路由追踪参数。
type TraceOptions struct {
	MaxHops      int
	ProbesPerHop int
	Timeout      time.Duration
	ResolvePTR   bool
}

// TraceHop 表示路由追踪中的一跳结果。
type TraceHop struct {
	TTL      int
	IP       string
	Hostname string
	RTTs     []float64 // -1 表示超时
	AvgMs    float64
	LossPct  float64
	Reached  bool
	Timeout  bool
}

// TraceRoute 使用原生 Windows ICMP API 逐跳追踪路由（无需管理员权限）。
func TraceRoute(ctx context.Context, host string, opts TraceOptions, onHop func(TraceHop)) (net.IP, error) {
	if opts.MaxHops <= 0 {
		opts.MaxHops = 30
	}
	if opts.MaxHops > 64 {
		opts.MaxHops = 64
	}
	if opts.ProbesPerHop <= 0 {
		opts.ProbesPerHop = 3
	}
	if opts.ProbesPerHop > 5 {
		opts.ProbesPerHop = 5
	}
	if opts.Timeout <= 0 {
		opts.Timeout = 1500 * time.Millisecond
	}

	cleanHost, herr := ValidateHost(host)
	if herr != nil {
		return nil, herr
	}
	targetIP, err := resolveHostCtx(ctx, cleanHost, 3*time.Second)
	if err != nil {
		return nil, fmt.Errorf("域名解析失败: %v", err)
	}
	sess, err := newICMPSession(targetIP, defaultICMPDataSize)
	if err != nil {
		return targetIP, fmt.Errorf("无法创建 ICMP 会话: %v", err)
	}
	defer sess.Close()

	for ttl := 1; ttl <= opts.MaxHops; ttl++ {
		if ctx.Err() != nil {
			return targetIP, ctx.Err()
		}
		hop := TraceHop{
			TTL:  ttl,
			RTTs: make([]float64, 0, opts.ProbesPerHop),
		}
		var sum float64
		okCnt := 0
		var hopIP net.IP
		for p := 0; p < opts.ProbesPerHop; p++ {
			if ctx.Err() != nil {
				return targetIP, ctx.Err()
			}
			rtt, _, _, respIP, perr := sess.pingWithTTL(targetIP, opts.Timeout, uint8(ttl))
			if respIP != nil && (perr == nil || perr.Error() == "TTL 超时") {
				if hopIP == nil {
					hopIP = respIP
				}
				ms := float64(rtt) / float64(time.Millisecond)
				if ms < 0.01 {
					ms = 0.01
				}
				hop.RTTs = append(hop.RTTs, ms)
				sum += ms
				okCnt++
				if perr == nil || respIP.Equal(targetIP) {
					hop.Reached = true
				}
			} else {
				hop.RTTs = append(hop.RTTs, -1)
			}
		}
		if hopIP != nil {
			hop.IP = hopIP.String()
			if opts.ResolvePTR {
				ptrCtx, cancel := context.WithTimeout(ctx, 800*time.Millisecond)
				names, _ := net.DefaultResolver.LookupAddr(ptrCtx, hop.IP)
				cancel()
				if len(names) > 0 {
					hop.Hostname = SanitizeText(strings.TrimSuffix(names[0], "."), 128)
				}
			}
		} else {
			hop.Timeout = true
		}
		if okCnt > 0 {
			hop.AvgMs = sum / float64(okCnt)
		}
		hop.LossPct = float64(opts.ProbesPerHop-okCnt) / float64(opts.ProbesPerHop) * 100
		if onHop != nil {
			onHop(hop)
		}
		if hop.Reached {
			break
		}
	}
	return targetIP, nil
}

func errnoValue(e error) uintptr {
	if errno, ok := e.(syscall.Errno); ok {
		return uintptr(errno)
	}
	return 0
}

// statusText 将 Windows ICMP 状态码转换为中文提示。
func statusText(code uint32) string {
	switch code {
	case 0:
		return "成功"
	case 11001:
		return "接收缓冲区太小"
	case 11002:
		return "目标网络不可达"
	case 11003:
		return "目标主机不可达"
	case 11004:
		return "目标协议不可达"
	case 11005:
		return "目标端口不可达"
	case 11006:
		return "资源不足"
	case 11007:
		return "无效的 IP 选项"
	case 11008:
		return "网卡硬件错误"
	case 11009:
		return "数据包过大"
	case 11010:
		return "请求超时"
	case 11011:
		return "无效的请求"
	case 11012:
		return "路由错误"
	case 11013, 11014:
		return "TTL 超时"
	case 11015:
		return "目标地址无效"
	case 11050:
		return "一般性故障"
	default:
		return fmt.Sprintf("ICMP 错误 (代码 %d)", code)
	}
}
