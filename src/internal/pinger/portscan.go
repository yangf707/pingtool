package pinger

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"net"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

const MaxScanPorts = 65535

// PortResult 保存单个端口的扫描结果。
type PortResult struct {
	Port    int
	Service string
	Open    bool
	RTTMs   float64
	Banner  string
	Err     string
}

var commonServices = map[int]string{
	21:    "FTP",
	22:    "SSH",
	23:    "Telnet",
	25:    "SMTP",
	53:    "DNS",
	67:    "DHCP",
	80:    "HTTP",
	110:   "POP3",
	111:   "RPCBind",
	123:   "NTP",
	135:   "MSRPC",
	137:   "NetBIOS",
	139:   "NetBIOS-SSN",
	143:   "IMAP",
	161:   "SNMP",
	389:   "LDAP",
	443:   "HTTPS",
	445:   "SMB",
	465:   "SMTPS",
	514:   "Syslog",
	587:   "SMTP-Sub",
	636:   "LDAPS",
	873:   "Rsync",
	993:   "IMAPS",
	995:   "POP3S",
	1080:  "SOCKS",
	1433:  "MSSQL",
	1521:  "Oracle",
	1883:  "MQTT",
	2049:  "NFS",
	2181:  "ZooKeeper",
	2375:  "Docker",
	2379:  "etcd",
	3000:  "HTTP-Dev/Grafana",
	3306:  "MySQL",
	3389:  "RDP",
	4369:  "EPMD",
	5000:  "HTTP-Alt",
	5432:  "PostgreSQL",
	5672:  "RabbitMQ",
	5900:  "VNC",
	5985:  "WinRM-HTTP",
	5986:  "WinRM-HTTPS",
	6379:  "Redis",
	6443:  "Kubernetes-API",
	7001:  "WebLogic",
	8000:  "HTTP-Alt",
	8080:  "HTTP-Proxy",
	8081:  "HTTP-Alt",
	8443:  "HTTPS-Alt",
	8848:  "Nacos",
	9000:  "PHP-FPM/MinIO",
	9090:  "Prometheus",
	9092:  "Kafka",
	9200:  "Elasticsearch",
	9300:  "ES-Transport",
	10050: "Zabbix-Agent",
	10051: "Zabbix-Server",
	11211: "Memcached",
	15672: "RabbitMQ-Web",
	27017: "MongoDB",
}

func ServiceName(port int) string {
	if s, ok := commonServices[port]; ok {
		return s
	}
	return "-"
}

// ParsePorts 解析端口表达式，如 "22,80,443,8000-8090"，也支持 "all" / "*" / "全部" 扫描 1-65535 全端口。
func ParsePorts(expr string) ([]int, error) {
	expr = strings.ReplaceAll(expr, "，", ",")
	expr = strings.ReplaceAll(expr, "；", ",")
	expr = strings.ReplaceAll(expr, ";", ",")
	expr = strings.TrimSpace(expr)
	if expr == "" {
		return nil, errors.New("请输入要扫描的端口")
	}
	lower := strings.ToLower(expr)
	if lower == "all" || lower == "*" || lower == "全部" || lower == "全端口" {
		out := make([]int, MaxScanPorts)
		for i := 0; i < MaxScanPorts; i++ {
			out[i] = i + 1
		}
		return out, nil
	}
	seen := make([]bool, MaxScanPorts+1)
	var out []int
	for _, token := range strings.Split(expr, ",") {
		token = strings.TrimSpace(token)
		if token == "" {
			continue
		}
		if strings.Contains(token, "-") {
			parts := strings.Split(token, "-")
			if len(parts) != 2 {
				return nil, fmt.Errorf("端口区间格式无效: %s", token)
			}
			a, err1 := parsePort(parts[0])
			b, err2 := parsePort(parts[1])
			if err1 != nil || err2 != nil {
				return nil, fmt.Errorf("端口区间无效: %s", token)
			}
			if a > b {
				a, b = b, a
			}
			for p := a; p <= b; p++ {
				if seen[p] {
					continue
				}
				seen[p] = true
				out = append(out, p)
			}
			continue
		}
		p, err := parsePort(token)
		if err != nil {
			return nil, err
		}
		if seen[p] {
			continue
		}
		seen[p] = true
		out = append(out, p)
	}
	if len(out) == 0 {
		return nil, errors.New("未解析到有效端口")
	}
	sort.Ints(out)
	return out, nil
}

// ScanPorts 使用固定并发工作池扫描指定主机的 TCP 端口（支持 1-65535 全端口低内存扫描）。
func ScanPorts(ctx context.Context, host string, ports []int, concurrency int, timeout time.Duration, grabBanner bool, onResult func(PortResult)) (net.IP, error) {
	if concurrency < 1 {
		concurrency = 1
	}
	if concurrency > 1024 {
		concurrency = 1024
	}
	if concurrency > len(ports) && len(ports) > 0 {
		concurrency = len(ports)
	}
	if timeout <= 0 {
		timeout = 800 * time.Millisecond
	}
	cleanHost, herr := ValidateHost(host)
	if herr != nil {
		return nil, herr
	}
	ip, err := resolveHostCtx(ctx, cleanHost, 3*time.Second)
	if err != nil {
		return nil, fmt.Errorf("域名解析失败: %v", err)
	}
	if len(ports) == 0 {
		return ip, nil
	}

	jobs := make(chan int, concurrency*2)
	var wg sync.WaitGroup
	for i := 0; i < concurrency; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for p := range jobs {
				if ctx.Err() != nil {
					return
				}
				res := scanOnePort(ctx, ip, cleanHost, p, timeout, grabBanner)
				if onResult != nil && ctx.Err() == nil {
					onResult(res)
				}
			}
		}()
	}

sendLoop:
	for _, port := range ports {
		select {
		case <-ctx.Done():
			break sendLoop
		case jobs <- port:
		}
	}
	close(jobs)
	wg.Wait()
	return ip, ctx.Err()
}

func scanOnePort(ctx context.Context, ip net.IP, host string, port int, timeout time.Duration, grabBanner bool) PortResult {
	res := PortResult{Port: port, Service: ServiceName(port)}
	dialer := &net.Dialer{Timeout: timeout}
	addr := net.JoinHostPort(ip.String(), strconv.Itoa(port))
	start := time.Now()
	conn, err := dialer.DialContext(ctx, "tcp", addr)
	elapsed := time.Since(start)
	if err != nil {
		res.Err = err.Error()
		return res
	}
	defer conn.Close()

	res.Open = true
	res.RTTMs = float64(elapsed) / float64(time.Millisecond)
	if grabBanner {
		res.Banner = readBanner(conn, host, port)
	}
	return res
}

func readBanner(conn net.Conn, host string, port int) string {
	_ = conn.SetReadDeadline(time.Now().Add(350 * time.Millisecond))
	// 对 HTTP 常用端口尝试发送轻量 HEAD（严格防范 CRLF 注入，IPv6 自动加方括号）
	isHTTP := port == 80 || port == 8080 || port == 8000 || port == 8081 || port == 3000 || port == 5000 || port == 9090 || port == 9200
	if isHTTP {
		hdrHost := SanitizeText(host, maxHostLen)
		if strings.ContainsAny(hdrHost, " \t\r\n") || hdrHost == "" {
			hdrHost = "localhost"
		} else if ip := net.ParseIP(hdrHost); ip != nil && ip.To4() == nil {
			hdrHost = "[" + hdrHost + "]"
		}
		_ = conn.SetWriteDeadline(time.Now().Add(200 * time.Millisecond))
		_, _ = fmt.Fprintf(conn, "HEAD / HTTP/1.0\r\nHost: %s\r\nConnection: close\r\n\r\n", hdrHost)
	}
	r := bufio.NewReaderSize(conn, 256)
	line, err := r.ReadString('\n')
	if err != nil && len(line) == 0 {
		return ""
	}
	line = strings.TrimSpace(line)
	var clean strings.Builder
	for _, ru := range line {
		if ru >= 32 && ru < 127 {
			clean.WriteRune(ru)
		}
		if clean.Len() >= 64 {
			break
		}
	}
	return clean.String()
}
