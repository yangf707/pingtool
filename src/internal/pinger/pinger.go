package pinger

import (
	"context"
	"errors"
	"fmt"
	"math"
	"net"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Kind 是探测协议类型。
type Kind uint8

const (
	KindICMP Kind = iota
	KindTCP
	KindHTTP
)

func (k Kind) String() string {
	switch k {
	case KindTCP:
		return "TCP"
	case KindHTTP:
		return "HTTP"
	default:
		return "ICMP"
	}
}

// Mode 是测试结束条件。
type Mode uint8

const (
	ModeCount Mode = iota
	ModeDuration
	ModeContinuous
)

// Config 保存一次测试的参数。
type Config struct {
	Mode            Mode
	Count           int
	Duration        time.Duration
	Interval        time.Duration
	Timeout         time.Duration
	Concurrency     int
	HighLatency     time.Duration
	PacketSize      int
	InsecureHTTPS   bool
	AlertEnabled    bool
	AlertLossPct    float64
	AlertConsecFail int
	AlertCooldown   time.Duration
}

func (c *Config) normalize() {
	if c.Count < 1 {
		c.Count = 1
	}
	if c.Duration <= 0 {
		c.Duration = time.Minute
	}
	if c.Interval <= 0 {
		c.Interval = time.Second
	}
	if c.Timeout <= 0 {
		c.Timeout = 2 * time.Second
	}
	if c.Concurrency < 1 {
		c.Concurrency = 1
	}
	if c.Concurrency > 1024 {
		c.Concurrency = 1024
	}
	if c.PacketSize <= 0 {
		c.PacketSize = defaultICMPDataSize
	}
	if c.PacketSize < minICMPDataSize {
		c.PacketSize = minICMPDataSize
	}
	if c.PacketSize > maxICMPDataSize {
		c.PacketSize = maxICMPDataSize
	}
	if c.AlertConsecFail <= 0 {
		c.AlertConsecFail = 3
	}
	if c.AlertCooldown <= 0 {
		c.AlertCooldown = 15 * time.Second
	}
}

// Target 是一个已解析的测试目标。
type Target struct {
	Raw    string
	Host   string
	Port   int
	Kind   Kind
	URL    string
	Alias  string
	UseTLS bool
}

func (t Target) Label() string {
	switch t.Kind {
	case KindTCP:
		return net.JoinHostPort(t.Host, strconv.Itoa(t.Port))
	case KindHTTP:
		if t.URL != "" {
			return t.URL
		}
		return net.JoinHostPort(t.Host, strconv.Itoa(t.Port))
	default:
		return t.Host
	}
}

func (t Target) String() string {
	return t.Label()
}

func parsePort(s string) (int, error) {
	s = strings.TrimSpace(s)
	port, err := strconv.Atoi(s)
	if err != nil {
		return 0, fmt.Errorf("端口无效: %q", s)
	}
	if port < 1 || port > 65535 {
		return 0, fmt.Errorf("端口超出范围: %d", port)
	}
	return port, nil
}

// Status 是目标状态。
type Status uint8

const (
	StatusWaiting Status = iota
	StatusTesting
	StatusDone
	StatusError
)

// Probe 是一次探测的结果。
type Probe struct {
	Seq        int
	At         time.Time
	RTT        time.Duration
	OK         bool
	Err        string
	TTL        int
	Bytes      int
	Addr       string
	StatusCode int
	TLSMs      float64
}

// AlertEvent 表示一条告警或恢复事件。
type AlertEvent struct {
	At      time.Time
	Target  string
	Alias   string
	Level   string // "error" | "warn" | "ok"
	Message string
}

const SparkCapacity = 28

// TargetStatus 是目标的实时统计信息。
type TargetStatus struct {
	Target        Target
	Resolved      net.IP
	DNSTime       float64 // 域名解析耗时（毫秒）
	Status        Status
	Sent          int
	Recv          int
	Fail          int
	Last          float64 // 最近一次成功探测的延迟（毫秒）
	Min           float64
	Max           float64
	Sum           float64
	PrevOKRTT     float64
	HasPrevOK     bool
	JitterSum     float64
	JitterCount   int
	P95           float64
	P99           float64
	CurConsecFail int
	MaxConsecFail int
	LastTTL       int
	HTTPStatus    int
	LastTLSMs     float64
	LastOKAt      time.Time
	Elapsed       time.Duration
	LastErr       string
	StartedAt     time.Time

	Spark     [SparkCapacity]float32
	SparkOK   uint32 // bit i = 1 表示成功
	SparkLen  uint8
	OrigIndex int // Engine 中的索引，方便筛选排序后操作
}

func (s TargetStatus) Loss() float64 {
	if s.Sent <= 0 {
		return 0
	}
	return float64(s.Sent-s.Recv) / float64(s.Sent) * 100
}

func (s TargetStatus) Avg() float64 {
	if s.Recv <= 0 {
		return 0
	}
	return s.Sum / float64(s.Recv)
}

// Jitter 返回相邻成功探测的 RTT 平均绝对差值（RFC 风格网络抖动）。
func (s TargetStatus) Jitter() float64 {
	if s.JitterCount <= 0 {
		return 0
	}
	return s.JitterSum / float64(s.JitterCount)
}

type ring struct {
	buf   []Probe
	start int
	n     int
}

func newRing(size int) *ring {
	if size < 1 {
		size = 1
	}
	return &ring{buf: make([]Probe, size)}
}

func (r *ring) add(p Probe) {
	if r.n < len(r.buf) {
		r.buf[(r.start+r.n)%len(r.buf)] = p
		r.n++
		return
	}
	r.buf[r.start] = p
	r.start = (r.start + 1) % len(r.buf)
}

func (r *ring) all() []Probe {
	out := make([]Probe, r.n)
	for i := 0; i < r.n; i++ {
		out[i] = r.buf[(r.start+i)%len(r.buf)]
	}
	return out
}

func (r *ring) clear() {
	r.start = 0
	r.n = 0
}

func ringSize(cfg Config) int {
	n := cfg.Count
	switch cfg.Mode {
	case ModeDuration:
		n = int(cfg.Duration/cfg.Interval) + 1
	case ModeContinuous:
		n = 1024
	}
	if n < 64 {
		n = 64
	}
	if n > 4096 {
		n = 4096
	}
	return n
}

const maxSamplesForPct = 2048

type targetMeta struct {
	samples    []float64
	sampleIdx  int
	sampleFull bool
	lastAlert  time.Time
	alertState string // "" | "down" | "warn"
	runGen     uint64
}

func (m *targetMeta) addSample(ms float64) {
	if len(m.samples) < maxSamplesForPct {
		m.samples = append(m.samples, ms)
		return
	}
	m.samples[m.sampleIdx] = ms
	m.sampleIdx = (m.sampleIdx + 1) % maxSamplesForPct
	m.sampleFull = true
}

func (m *targetMeta) percentiles() (p95, p99 float64) {
	n := len(m.samples)
	if n == 0 {
		return 0, 0
	}
	tmp := make([]float64, n)
	copy(tmp, m.samples)
	sort.Float64s(tmp)
	p95 = percentileSorted(tmp, 0.95)
	p99 = percentileSorted(tmp, 0.99)
	return p95, p99
}

func percentileSorted(sorted []float64, q float64) float64 {
	if len(sorted) == 0 {
		return 0
	}
	if len(sorted) == 1 {
		return sorted[0]
	}
	pos := q * float64(len(sorted)-1)
	lo := int(math.Floor(pos))
	hi := int(math.Ceil(pos))
	if lo == hi {
		return sorted[lo]
	}
	frac := pos - float64(lo)
	return sorted[lo]*(1-frac) + sorted[hi]*frac
}

// Engine 负责并发调度所有目标的探测。
type Engine struct {
	mu       sync.Mutex
	cfg      Config
	targets  []Target
	statuses []TargetStatus
	probes   []*ring
	meta     []targetMeta
	running  bool
	paused   bool
	pauseCh  chan struct{} // closed while unpaused; recreated while paused
	ctx      context.Context
	cancel   context.CancelFunc
	started  time.Time
	finished time.Time
	rev      uint64
	active   int
	doneCnt  int

	alerts    []AlertEvent
	onAlert   func(AlertEvent)
	retestWG  sync.WaitGroup
}

func New(cfg Config, targets []Target) *Engine {
	cfg.normalize()
	ch := make(chan struct{})
	close(ch)
	return &Engine{
		cfg:     cfg,
		targets: append([]Target(nil), targets...),
		pauseCh: ch,
	}
}

func (e *Engine) SetOnAlert(fn func(AlertEvent)) {
	e.mu.Lock()
	e.onAlert = fn
	e.mu.Unlock()
}

func (e *Engine) Config() Config {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.cfg
}

func (e *Engine) Start() error {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.running {
		return errors.New("测试已在运行")
	}
	if len(e.targets) == 0 {
		return errors.New("没有目标")
	}
	e.cfg.normalize()
	n := len(e.targets)
	e.statuses = make([]TargetStatus, n)
	e.probes = make([]*ring, n)
	e.meta = make([]targetMeta, n)
	size := ringSize(e.cfg)
	for i, t := range e.targets {
		e.statuses[i] = TargetStatus{Target: t, Status: StatusWaiting, OrigIndex: i}
		e.probes[i] = newRing(size)
	}
	e.running = true
	e.paused = false
	e.pauseCh = make(chan struct{})
	close(e.pauseCh)
	e.ctx, e.cancel = context.WithCancel(context.Background())
	e.started = time.Now()
	e.finished = time.Time{}
	e.rev = 0
	e.active = 0
	e.doneCnt = 0
	e.alerts = nil
	go e.run(e.ctx)
	return nil
}

func (e *Engine) resumeLocked() {
	if !e.paused {
		return
	}
	e.paused = false
	if e.pauseCh != nil {
		close(e.pauseCh)
		e.pauseCh = nil
	}
}

func (e *Engine) run(ctx context.Context) {
	e.mu.Lock()
	cfg := e.cfg
	n := len(e.targets)
	e.mu.Unlock()

	sem := make(chan struct{}, cfg.Concurrency)
	var wg sync.WaitGroup
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			select {
			case sem <- struct{}{}:
			case <-ctx.Done():
				return
			}
			defer func() { <-sem }()
			e.runTarget(ctx, idx, 0)
		}(i)
	}
	wg.Wait()

	e.mu.Lock()
	anyActive := false
	for _, st := range e.statuses {
		if st.Status == StatusTesting || (ctx.Err() == nil && st.Status == StatusWaiting) {
			anyActive = true
			break
		}
	}
	if !anyActive {
		e.running = false
		e.resumeLocked()
		e.finished = time.Now()
	}
	e.rev++
	e.mu.Unlock()
}

// RetestTarget 单独重置并重新测试某个目标（即使整体已结束也可以执行）。
func (e *Engine) RetestTarget(idx int) error {
	e.mu.Lock()
	if idx < 0 || idx >= len(e.targets) {
		e.mu.Unlock()
		return errors.New("目标索引无效")
	}
	if e.statuses[idx].Status == StatusTesting {
		e.mu.Unlock()
		return errors.New("该目标正在测试中")
	}
	t := e.targets[idx]
	e.meta[idx].runGen++
	gen := e.meta[idx].runGen
	e.statuses[idx] = TargetStatus{Target: t, Status: StatusWaiting, OrigIndex: idx}
	e.probes[idx].clear()
	e.meta[idx].samples = nil
	e.meta[idx].sampleIdx = 0
	e.meta[idx].sampleFull = false
	e.meta[idx].alertState = ""
	if e.ctx == nil || e.ctx.Err() != nil {
		e.ctx, e.cancel = context.WithCancel(context.Background())
		e.running = true
		e.paused = false
		ch := make(chan struct{})
		close(ch)
		e.pauseCh = ch
		e.finished = time.Time{}
	}
	ctx := e.ctx
	e.rev++
	e.mu.Unlock()

	e.retestWG.Add(1)
	go func() {
		defer e.retestWG.Done()
		e.runTarget(ctx, idx, gen)
		e.mu.Lock()
		anyTesting := false
		for _, st := range e.statuses {
			if st.Status == StatusTesting || st.Status == StatusWaiting {
				anyTesting = true
				break
			}
		}
		if !anyTesting && e.running {
			e.running = false
			e.finished = time.Now()
		}
		e.rev++
		e.mu.Unlock()
	}()
	return nil
}

// RemoveTarget 从当前快照中移除一个目标（标记索引重排）。
func (e *Engine) RemoveTarget(idx int) bool {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.running || idx < 0 || idx >= len(e.targets) {
		return false
	}
	e.targets = append(e.targets[:idx], e.targets[idx+1:]...)
	e.statuses = append(e.statuses[:idx], e.statuses[idx+1:]...)
	e.probes = append(e.probes[:idx], e.probes[idx+1:]...)
	e.meta = append(e.meta[:idx], e.meta[idx+1:]...)
	for i := range e.statuses {
		e.statuses[i].OrigIndex = i
	}
	e.rev++
	return true
}

func (e *Engine) Pause() {
	e.mu.Lock()
	defer e.mu.Unlock()
	if !e.running || e.paused {
		return
	}
	e.paused = true
	e.pauseCh = make(chan struct{})
	e.rev++
}

func (e *Engine) Resume() {
	e.mu.Lock()
	defer e.mu.Unlock()
	if !e.paused {
		return
	}
	e.resumeLocked()
	e.rev++
}

func (e *Engine) Paused() bool {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.paused
}

func (e *Engine) waitIfPaused(ctx context.Context) bool {
	for {
		e.mu.Lock()
		paused := e.paused
		ch := e.pauseCh
		e.mu.Unlock()
		if !paused {
			return true
		}
		select {
		case <-ctx.Done():
			return false
		case <-ch:
		}
	}
}

func (e *Engine) runTarget(ctx context.Context, idx int, gen uint64) {
	e.mu.Lock()
	if idx >= len(e.targets) || e.meta[idx].runGen != gen {
		e.mu.Unlock()
		return
	}
	t := e.targets[idx]
	cfg := e.cfg
	e.statuses[idx].Status = StatusTesting
	e.statuses[idx].StartedAt = time.Now()
	e.active++
	e.rev++
	e.mu.Unlock()

	defer func() {
		e.mu.Lock()
		if e.active > 0 {
			e.active--
		}
		e.doneCnt++
		e.mu.Unlock()
	}()

	resolveTimeout := cfg.Timeout
	if resolveTimeout > 3*time.Second {
		resolveTimeout = 3 * time.Second
	}
	dnsStart := time.Now()
	ip, err := resolveHostCtx(ctx, t.Host, resolveTimeout)
	dnsMs := float64(time.Since(dnsStart)) / float64(time.Millisecond)
	if err != nil {
		if ctx.Err() != nil {
			e.finishTarget(idx, gen)
			return
		}
		e.failTarget(idx, gen, "域名解析失败: "+err.Error())
		return
	}
	e.mu.Lock()
	if idx < len(e.statuses) && e.meta[idx].runGen == gen {
		e.statuses[idx].Resolved = ip
		e.statuses[idx].DNSTime = dnsMs
		e.rev++
	}
	e.mu.Unlock()

	var sess *icmpSession
	if t.Kind == KindICMP {
		sess, err = newICMPSession(ip, cfg.PacketSize)
		if err != nil {
			e.failTarget(idx, gen, "无法创建 ICMP 会话: "+err.Error())
			return
		}
		defer sess.Close()
	}

	start := time.Now()
	next := start
	seq := 0
	for {
		if !e.waitIfPaused(ctx) {
			e.finishTarget(idx, gen)
			return
		}
		select {
		case <-ctx.Done():
			e.finishTarget(idx, gen)
			return
		default:
		}
		if cfg.Mode == ModeCount && seq >= cfg.Count {
			break
		}
		if cfg.Mode == ModeDuration && time.Since(start) >= cfg.Duration {
			break
		}
		seq++

		var rtt time.Duration
		var perr error
		var ttl, nbytes, statusCode int
		var tlsMs float64
		switch t.Kind {
		case KindICMP:
			rtt, ttl, nbytes, perr = sess.Ping(ip, seq, cfg.Timeout)
		case KindTCP:
			rtt, perr = tcpProbeCtx(ctx, ip, t.Port, cfg.Timeout)
		case KindHTTP:
			rtt, statusCode, tlsMs, perr = httpProbe(ctx, t, ip, cfg.Timeout, cfg.InsecureHTTPS)
		}
		if ctx.Err() != nil {
			e.finishTarget(idx, gen)
			return
		}
		e.record(idx, gen, seq, rtt, perr, ttl, nbytes, statusCode, tlsMs, ip)

		if cfg.Mode == ModeCount && seq >= cfg.Count {
			break
		}
		next = next.Add(cfg.Interval)
		wait := time.Until(next)
		if wait < 0 {
			wait = 0
			next = time.Now()
		}
		if cfg.Mode == ModeDuration {
			if remain := cfg.Duration - time.Since(start); wait > remain {
				wait = remain
			}
		}
		if wait > 0 {
			timer := time.NewTimer(wait)
			select {
			case <-ctx.Done():
				timer.Stop()
				e.finishTarget(idx, gen)
				return
			case <-timer.C:
			}
		}
	}
	e.finishTarget(idx, gen)
}

func (e *Engine) record(idx int, gen uint64, seq int, rtt time.Duration, perr error, ttl, nbytes, statusCode int, tlsMs float64, ip net.IP) {
	now := time.Now()
	p := Probe{
		Seq:        seq,
		At:         now,
		RTT:        rtt,
		OK:         perr == nil,
		TTL:        ttl,
		Bytes:      nbytes,
		Addr:       ip.String(),
		StatusCode: statusCode,
		TLSMs:      tlsMs,
	}
	if perr != nil {
		p.Err = perr.Error()
		p.RTT = 0
	}

	var alertEv *AlertEvent
	var onAlert func(AlertEvent)

	e.mu.Lock()
	if idx >= len(e.statuses) || e.meta[idx].runGen != gen {
		e.mu.Unlock()
		return
	}
	st := &e.statuses[idx]
	m := &e.meta[idx]
	st.Sent++
	ms := float64(rtt) / float64(time.Millisecond)
	if p.OK {
		st.Recv++
		st.Last = ms
		st.CurConsecFail = 0
		st.LastOKAt = now
		if ttl > 0 {
			st.LastTTL = ttl
		}
		if statusCode > 0 {
			st.HTTPStatus = statusCode
		}
		if tlsMs > 0 {
			st.LastTLSMs = tlsMs
		}
		if st.Recv == 1 || ms < st.Min {
			st.Min = ms
		}
		if st.Recv == 1 || ms > st.Max {
			st.Max = ms
		}
		st.Sum += ms
		if st.HasPrevOK {
			st.JitterSum += math.Abs(ms - st.PrevOKRTT)
			st.JitterCount++
		}
		st.PrevOKRTT = ms
		st.HasPrevOK = true
		m.addSample(ms)
		st.P95, st.P99 = m.percentiles()
	} else {
		st.Fail++
		st.CurConsecFail++
		if st.CurConsecFail > st.MaxConsecFail {
			st.MaxConsecFail = st.CurConsecFail
		}
		if statusCode > 0 {
			st.HTTPStatus = statusCode
		}
		st.LastErr = p.Err
	}
	// 更新内嵌 Sparkline 环形缓冲
	pushSpark(st, p.OK, ms)

	if !st.StartedAt.IsZero() {
		st.Elapsed = time.Since(st.StartedAt)
	}
	e.probes[idx].add(p)
	e.rev++

	// 告警判定（仅在未取消时触发回调）
	if e.cfg.AlertEnabled && (e.ctx == nil || e.ctx.Err() == nil) {
		ev := e.checkAlertLocked(st, m, p, ms, now)
		if ev != nil {
			alertEv = ev
			e.alerts = append(e.alerts, *ev)
			if len(e.alerts) > 500 {
				e.alerts = e.alerts[len(e.alerts)-500:]
			}
			onAlert = e.onAlert
		}
	}
	e.mu.Unlock()

	if alertEv != nil && onAlert != nil {
		onAlert(*alertEv)
	}
}

func pushSpark(st *TargetStatus, ok bool, ms float64) {
	if st.SparkLen < SparkCapacity {
		pos := int(st.SparkLen)
		if ok {
			st.Spark[pos] = float32(ms)
			st.SparkOK |= (1 << uint(pos))
		} else {
			st.Spark[pos] = 0
			st.SparkOK &^= (1 << uint(pos))
		}
		st.SparkLen++
		return
	}
	copy(st.Spark[:SparkCapacity-1], st.Spark[1:])
	st.Spark[SparkCapacity-1] = 0
	st.SparkOK >>= 1
	if ok {
		st.Spark[SparkCapacity-1] = float32(ms)
		st.SparkOK |= (1 << uint(SparkCapacity-1))
	}
}

func alertTargetLabel(t Target) string {
	if t.Kind == KindHTTP && t.URL != "" {
		if u, err := url.Parse(t.URL); err == nil {
			return u.Redacted()
		}
	}
	return t.Label()
}

func (e *Engine) checkAlertLocked(st *TargetStatus, m *targetMeta, p Probe, ms float64, now time.Time) *AlertEvent {
	cfg := e.cfg
	coolOK := m.lastAlert.IsZero() || now.Sub(m.lastAlert) >= cfg.AlertCooldown
	tgtLabel := alertTargetLabel(st.Target)

	// 恢复事件
	if p.OK && (m.alertState == "down" || (m.alertState == "warn" && (cfg.HighLatency <= 0 || ms <= float64(cfg.HighLatency)/float64(time.Millisecond)))) {
		m.alertState = ""
		m.lastAlert = now
		return &AlertEvent{
			At:      now,
			Target:  tgtLabel,
			Alias:   st.Target.Alias,
			Level:   "ok",
			Message: fmt.Sprintf("已恢复连通（当前 %.1f ms）", ms),
		}
	}
	if !p.OK && st.CurConsecFail >= cfg.AlertConsecFail && coolOK && m.alertState != "down" {
		m.alertState = "down"
		m.lastAlert = now
		return &AlertEvent{
			At:      now,
			Target:  tgtLabel,
			Alias:   st.Target.Alias,
			Level:   "error",
			Message: fmt.Sprintf("连续失败 %d 次（%s）", st.CurConsecFail, p.Err),
		}
	}
	if p.OK && cfg.HighLatency > 0 {
		th := float64(cfg.HighLatency) / float64(time.Millisecond)
		if ms > th && coolOK && m.alertState == "" {
			m.alertState = "warn"
			m.lastAlert = now
			return &AlertEvent{
				At:      now,
				Target:  tgtLabel,
				Alias:   st.Target.Alias,
				Level:   "warn",
				Message: fmt.Sprintf("高延迟 %.1f ms（阈值 %.0f ms）", ms, th),
			}
		}
	}
	if cfg.AlertLossPct > 0 && st.Sent >= 5 && st.Loss() >= cfg.AlertLossPct && coolOK && m.alertState != "down" {
		m.alertState = "warn"
		m.lastAlert = now
		return &AlertEvent{
			At:      now,
			Target:  tgtLabel,
			Alias:   st.Target.Alias,
			Level:   "warn",
			Message: fmt.Sprintf("丢包率 %.1f%% 超过阈值 %.1f%%", st.Loss(), cfg.AlertLossPct),
		}
	}
	return nil
}

func (e *Engine) finishTarget(idx int, gen uint64) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if idx >= len(e.statuses) || e.meta[idx].runGen != gen {
		return
	}
	st := &e.statuses[idx]
	if st.Status == StatusTesting {
		if st.Sent > 0 && st.Recv == 0 {
			st.Status = StatusError
		} else {
			st.Status = StatusDone
		}
	}
	if !st.StartedAt.IsZero() {
		st.Elapsed = time.Since(st.StartedAt)
	}
	e.rev++
}

func (e *Engine) failTarget(idx int, gen uint64, msg string) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if idx >= len(e.statuses) || e.meta[idx].runGen != gen {
		return
	}
	st := &e.statuses[idx]
	if st.Sent == 0 {
		st.Sent = 1
		st.Fail = 1
		st.CurConsecFail = 1
		st.MaxConsecFail = 1
	}
	st.LastErr = msg
	st.Status = StatusError
	if !st.StartedAt.IsZero() {
		st.Elapsed = time.Since(st.StartedAt)
	}
	pushSpark(st, false, 0)
	e.rev++
}

func (e *Engine) Stop() {
	e.mu.Lock()
	cancel := e.cancel
	e.resumeLocked()
	e.mu.Unlock()
	if cancel != nil {
		cancel()
	}
}

func (e *Engine) Running() bool {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.running
}

func (e *Engine) Elapsed() time.Duration {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.started.IsZero() {
		return 0
	}
	if e.running {
		return time.Since(e.started)
	}
	return e.finished.Sub(e.started)
}

func (e *Engine) Progress() float64 {
	e.mu.Lock()
	defer e.mu.Unlock()
	if len(e.statuses) == 0 {
		return 0
	}
	switch e.cfg.Mode {
	case ModeCount:
		total := float64(len(e.statuses) * e.cfg.Count)
		if total <= 0 {
			return 0
		}
		sent := 0
		for _, st := range e.statuses {
			if st.Status == StatusError && st.Sent == 1 && st.Resolved == nil {
				sent += e.cfg.Count
			} else {
				sent += st.Sent
			}
		}
		p := float64(sent) / total
		if p > 1 {
			p = 1
		}
		return p
	case ModeDuration:
		if e.started.IsZero() || e.cfg.Duration <= 0 {
			return 0
		}
		var el time.Duration
		if e.running {
			el = time.Since(e.started)
		} else {
			el = e.finished.Sub(e.started)
		}
		p := float64(el) / float64(e.cfg.Duration)
		if p > 1 {
			p = 1
		}
		return p
	default:
		if e.running {
			return -1 // 持续模式不确定进度
		}
		return 1
	}
}

func (e *Engine) Revision() uint64 {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.rev
}

func (e *Engine) Alerts() []AlertEvent {
	e.mu.Lock()
	defer e.mu.Unlock()
	out := make([]AlertEvent, len(e.alerts))
	copy(out, e.alerts)
	return out
}

func (e *Engine) ClearAlerts() {
	e.mu.Lock()
	e.alerts = nil
	e.mu.Unlock()
}

func (e *Engine) Snapshot() []TargetStatus {
	e.mu.Lock()
	defer e.mu.Unlock()
	out := make([]TargetStatus, len(e.statuses))
	for i, st := range e.statuses {
		if st.Resolved != nil {
			ip := make(net.IP, len(st.Resolved))
			copy(ip, st.Resolved)
			st.Resolved = ip
		}
		out[i] = st
	}
	return out
}

func (e *Engine) Probes(idx int) []Probe {
	e.mu.Lock()
	defer e.mu.Unlock()
	if idx < 0 || idx >= len(e.probes) || e.probes[idx] == nil {
		return nil
	}
	return e.probes[idx].all()
}

func resolveHostCtx(ctx context.Context, host string, timeout time.Duration) (net.IP, error) {
	clean, err := ValidateHost(host)
	if err != nil {
		return nil, err
	}
	if ip := net.ParseIP(clean); ip != nil {
		return ip, nil
	}
	rctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	addrs, err := net.DefaultResolver.LookupIPAddr(rctx, clean)
	if err != nil {
		return nil, err
	}
	var v6 net.IP
	for _, a := range addrs {
		if ip4 := a.IP.To4(); ip4 != nil {
			return ip4, nil
		}
		if v6 == nil {
			v6 = a.IP
		}
	}
	if v6 != nil {
		return v6, nil
	}
	return nil, errors.New("域名解析失败")
}

func tcpProbeCtx(ctx context.Context, ip net.IP, port int, timeout time.Duration) (time.Duration, error) {
	dialer := &net.Dialer{Timeout: timeout}
	start := time.Now()
	conn, err := dialer.DialContext(ctx, "tcp", net.JoinHostPort(ip.String(), strconv.Itoa(port)))
	rtt := time.Since(start)
	if err != nil {
		return rtt, err
	}
	_ = conn.Close()
	return rtt, nil
}
