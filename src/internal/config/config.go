package config

import (
	"encoding/json"
	"io"
	"os"
	"path/filepath"
)

const (
	maxConfigBytes   = 1 << 20 // 1 MB
	maxPresetsCount  = 100
	maxPresetNameLen = 80
)

// Preset 表示一个保存的目标分组预设。
type Preset struct {
	Name    string `json:"name"`
	Targets string `json:"targets"`
}

// Settings 保存自动持久化的用户偏好、参数与预设分组。
type Settings struct {
	LastTargets     string   `json:"last_targets"`
	Mode            int      `json:"mode"` // 0=按包数 1=按时长 2=持续测试
	Count           int      `json:"count"`
	DurationSec     int      `json:"duration_sec"`
	IntervalMs      int      `json:"interval_ms"`
	TimeoutMs       int      `json:"timeout_ms"`
	Concurrency     int      `json:"concurrency"`
	HighLatencyMs   int      `json:"high_latency_ms"`
	PacketSize      int      `json:"packet_size"`
	InsecureHTTPS   bool     `json:"insecure_https"`
	AlertEnabled    bool     `json:"alert_enabled"`
	AlertSound      bool     `json:"alert_sound"`
	AlertConsecFail int      `json:"alert_consec_fail"`
	AlertLossPct    float64  `json:"alert_loss_pct"`
	AlertCooldownS  int      `json:"alert_cooldown_s"`
	AlwaysOnTop     bool     `json:"always_on_top"`
	Presets         []Preset `json:"presets"`
}

const DefaultTargets = "# 每行一个目标；支持 ICMP / TCP / HTTP / CIDR / IP段 / 行尾备注\n8.8.8.8 # Google DNS\n1.1.1.1 # Cloudflare DNS\n223.5.5.5 # 阿里 DNS\n114.114.114.114 # 114 DNS\nwww.baidu.com:443 # 百度 HTTPS 端口\nhttps://www.baidu.com # 百度 Web 健康检测"

func DefaultPresets() []Preset {
	return []Preset{
		{
			Name:    "常用公网 DNS",
			Targets: "223.5.5.5 # 阿里 DNS 主\n223.6.6.6 # 阿里 DNS 备\n119.29.29.29 # 腾讯 DNSPod\n114.114.114.114 # 114 DNS\n8.8.8.8 # Google DNS\n1.1.1.1 # Cloudflare DNS",
		},
		{
			Name:    "常见网站连通性 (ICMP+TCP+HTTP)",
			Targets: "www.baidu.com # 百度 ICMP\nwww.baidu.com:443 # 百度 TLS 端口\nhttps://www.baidu.com # 百度 HTTPS\nwww.qq.com:443 # 腾讯\nwww.aliyun.com:443 # 阿里云\ngithub.com:443 # GitHub",
		},
		{
			Name:    "内网网段巡检示例",
			Targets: "192.168.1.1 # 默认网关\n192.168.1.2-10 # 关键设备段\n192.168.1.1:80 # 路由器 Web\n192.168.1.1:443 # 路由器 HTTPS",
		},
	}
}

func Default() Settings {
	return Settings{
		LastTargets:     DefaultTargets,
		Mode:            0,
		Count:           50,
		DurationSec:     60,
		IntervalMs:      1000,
		TimeoutMs:       2000,
		Concurrency:     100,
		HighLatencyMs:   100,
		PacketSize:      32,
		InsecureHTTPS:   false,
		AlertEnabled:    true,
		AlertSound:      false,
		AlertConsecFail: 3,
		AlertLossPct:    20,
		AlertCooldownS:  20,
		AlwaysOnTop:     false,
		Presets:         DefaultPresets(),
	}
}

func configPath() string {
	dir := os.Getenv("APPDATA")
	if dir == "" {
		dir, _ = os.UserHomeDir()
	}
	return filepath.Join(dir, "PingToolPro", "config.json")
}

func clampInt(v, minV, maxV, def int) int {
	if v < minV {
		return def
	}
	if v > maxV {
		return maxV
	}
	return v
}

func Load() Settings {
	cfg := Default()
	f, err := os.Open(configPath())
	if err != nil {
		return cfg
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, maxConfigBytes+1))
	if err != nil || len(data) > maxConfigBytes {
		return cfg
	}
	if err := json.Unmarshal(data, &cfg); err != nil {
		return Default()
	}
	if cfg.Mode < 0 || cfg.Mode > 2 {
		cfg.Mode = 0
	}
	cfg.Count = clampInt(cfg.Count, 1, 100000, 50)
	cfg.DurationSec = clampInt(cfg.DurationSec, 1, 86400, 60)
	cfg.IntervalMs = clampInt(cfg.IntervalMs, 10, 600000, 1000)
	cfg.TimeoutMs = clampInt(cfg.TimeoutMs, 50, 600000, 2000)
	cfg.Concurrency = clampInt(cfg.Concurrency, 1, 1024, 100)
	if cfg.HighLatencyMs < 0 {
		cfg.HighLatencyMs = 0
	} else if cfg.HighLatencyMs > 600000 {
		cfg.HighLatencyMs = 600000
	}
	cfg.PacketSize = clampInt(cfg.PacketSize, 8, 65500, 32)
	cfg.AlertConsecFail = clampInt(cfg.AlertConsecFail, 1, 100, 3)
	if cfg.AlertLossPct < 0 {
		cfg.AlertLossPct = 0
	} else if cfg.AlertLossPct > 100 {
		cfg.AlertLossPct = 100
	}
	cfg.AlertCooldownS = clampInt(cfg.AlertCooldownS, 3, 600, 15)
	if len(cfg.Presets) > maxPresetsCount {
		cfg.Presets = cfg.Presets[:maxPresetsCount]
	}
	for i := range cfg.Presets {
		r := []rune(cfg.Presets[i].Name)
		if len(r) > maxPresetNameLen {
			cfg.Presets[i].Name = string(r[:maxPresetNameLen])
		}
	}
	if len(cfg.Presets) == 0 {
		cfg.Presets = DefaultPresets()
	}
	return cfg
}

// Save 采用临时文件 + Rename 原子写入，避免异常退出导致配置文件损坏。
func Save(cfg Settings) error {
	p := configPath()
	dir := filepath.Dir(p)
	if err := os.MkdirAll(dir, 0700); err != nil {
		return err
	}
	data, err := json.MarshalIndent(cfg, "", "  ")
	if err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, "config-*.tmp")
	if err != nil {
		return err
	}
	tmpPath := tmp.Name()
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		_ = os.Remove(tmpPath)
		return err
	}
	if err := tmp.Chmod(0600); err != nil {
		// Windows 上 Chmod 仅影响只读位，忽略非致命错误
	}
	if err := tmp.Close(); err != nil {
		_ = os.Remove(tmpPath)
		return err
	}
	if err := os.Rename(tmpPath, p); err != nil {
		_ = os.Remove(tmpPath)
		return err
	}
	return nil
}
