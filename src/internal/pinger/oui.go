package pinger

import (
	"net"
	"strings"
)

// ouiEntry 保存 OUI 前缀（前 3 字节大写无分隔符，如 "001A2B"）到厂商简称的映射。
var ouiVendors = map[string]string{
	// === 网络设备 / 路由器 / 交换机 / 防火墙 ===
	"00000C": "Cisco", "000142": "Cisco", "000427": "Cisco", "0007EB": "Cisco", "000A41": "Cisco",
	"000F23": "Cisco", "001243": "Cisco", "00146A": "Cisco", "00175A": "Cisco", "001A2F": "Cisco",
	"001BD5": "Cisco", "001D45": "Cisco", "0021A0": "Cisco", "002497": "Cisco", "0026CB": "Cisco",
	"3C0E23": "Cisco", "5006AB": "Cisco", "64A0E7": "Cisco", "A49B4F": "Cisco", "C8F9F9": "Cisco",
	"001882": "Huawei", "00259E": "Huawei", "00464B": "Huawei", "00E0FC": "Huawei", "04F938": "Huawei",
	"0819A6": "Huawei", "0C37DC": "Huawei", "101B54": "Huawei", "200BC7": "Huawei", "240995": "Huawei",
	"283CE4": "Huawei", "2C9D1E": "Huawei", "34CD6D": "Huawei", "4846FB": "Huawei", "4C1FCC": "Huawei",
	"548998": "Huawei", "5CE8EB": "Huawei", "70723C": "Huawei", "74A528": "Huawei", "80FB06": "Huawei",
	"84A8E4": "Huawei", "8828B3": "Huawei", "9C28EF": "Huawei", "A49947": "Huawei", "B43052": "Huawei",
	"C07009": "Huawei", "CC96A0": "Huawei", "D46AA8": "Huawei", "E0247F": "Huawei", "F4C714": "Huawei",
	"000FE2": "H3C", "002389": "H3C", "3822D6": "H3C", "3CE5A6": "H3C", "5866BA": "H3C",
	"5C0979": "H3C", "6C92BF": "H3C", "70BAEF": "H3C", "74EA4C": "H3C", "80F62E": "H3C",
	"9C061B": "H3C", "A4F33B": "H3C", "B8AF67": "H3C", "C44619": "H3C", "D07AB5": "H3C",
	"001A92": "Ruijie", "00D0F8": "Ruijie", "14144B": "Ruijie", "30B49E": "Ruijie", "58696C": "Ruijie",
	"70C94E": "Ruijie", "800588": "Ruijie", "9C63C0": "Ruijie", "B06EBF": "Ruijie", "EC1D7F": "Ruijie",
	"000AEB": "TP-Link", "001478": "TP-Link", "0019E0": "TP-Link", "0023CD": "TP-Link", "002719": "TP-Link",
	"14CF92": "TP-Link", "18A6F7": "TP-Link", "1C3BF3": "TP-Link", "20DCE6": "TP-Link", "30B5C2": "TP-Link",
	"3C46D8": "TP-Link", "50C7BF": "TP-Link", "54A703": "TP-Link", "60E327": "TP-Link", "647002": "TP-Link",
	"6C5AB0": "TP-Link", "74DA88": "TP-Link", "784476": "TP-Link", "8416F9": "TP-Link", "90F652": "TP-Link",
	"A42BB0": "TP-Link", "B04E26": "TP-Link", "C025E9": "TP-Link", "C4E984": "TP-Link", "D46E0E": "TP-Link",
	"E4D332": "TP-Link", "EC086B": "TP-Link", "F4F26D": "TP-Link",
	"001C10": "Linksys", "001D7E": "Linksys", "00226B": "Linksys",
	"00095B": "Netgear", "00146C": "Netgear", "001E2A": "Netgear", "204E7F": "Netgear", "4494FC": "Netgear", "A040A0": "Netgear",
	"00055D": "D-Link", "001346": "D-Link", "00179A": "D-Link", "001CF0": "D-Link", "1C7EE5": "D-Link", "B8A386": "D-Link",
	"00156D": "Ubiquiti", "002722": "Ubiquiti", "0418D6": "Ubiquiti", "18E829": "Ubiquiti", "24A43C": "Ubiquiti",
	"44D9E7": "Ubiquiti", "687251": "Ubiquiti", "7483C2": "Ubiquiti", "788A20": "Ubiquiti", "802AA8": "Ubiquiti",
	"B4FBE4": "Ubiquiti", "DC9FDB": "Ubiquiti", "F09FC2": "Ubiquiti",
	"000C42": "MikroTik", "18FD74": "MikroTik", "2CC81B": "MikroTik", "488F5A": "MikroTik", "4C5E0C": "MikroTik",
	"64D154": "MikroTik", "6C3B6B": "MikroTik", "744D28": "MikroTik", "B869F4": "MikroTik", "CC2DE0": "MikroTik",
	"D4CA6D": "MikroTik", "E48D8C": "MikroTik",
	"00090F": "Fortinet", "085B0E": "Fortinet", "704CA5": "Fortinet", "906CAC": "Fortinet", "E81CBA": "Fortinet",
	"000585": "Juniper", "00121E": "Juniper", "0019E2": "Juniper", "00239C": "Juniper", "288A1C": "Juniper",
	"000B86": "Aruba", "001A1E": "Aruba", "186472": "Aruba", "24DEC6": "Aruba", "6CF37F": "Aruba", "D8C7C8": "Aruba",
	"C83A35": "Tenda", "CC2D21": "Tenda", "D83214": "Tenda", "0495E6": "Tenda", "500FF5": "Tenda",
	"001E58": "Mercury", "207693": "Mercury", "388345": "Mercury", "44975A": "Mercury", "70AF6A": "Mercury",
	"001E7A": "ZTE", "002293": "ZTE", "2C26C5": "ZTE", "4C16F1": "ZTE", "74A78E": "ZTE", "D437D7": "ZTE",
	"00E04C": "Realtek", "525400": "QEMU/KVM",
	"00D861": "Sangfor", "000E5E": "Sangfor",

	// === 视频监控 / NVR / IPC ===
	"00408C": "Axis", "ACCC8E": "Axis", "B8A44F": "Axis",
	"040312": "Hikvision", "08A189": "Hikvision", "1012FB": "Hikvision", "1868CB": "Hikvision",
	"2857BE": "Hikvision", "4419B6": "Hikvision", "4CBD8F": "Hikvision", "54C415": "Hikvision",
	"5803FB": "Hikvision", "64DB8B": "Hikvision", "686DBC": "Hikvision", "807C62": "Hikvision",
	"8CE748": "Hikvision", "A41437": "Hikvision", "B4A382": "Hikvision", "BCAD28": "Hikvision",
	"C056E3": "Hikvision", "C42F90": "Hikvision", "D4E853": "Hikvision", "DC07F8": "Hikvision",
	"E0508B": "Hikvision", "EC71DB": "Hikvision", "F84DFC": "Hikvision",
	"001A07": "Dahua", "14A78B": "Dahua", "24526A": "Dahua", "38AF29": "Dahua", "3CEF8C": "Dahua",
	"40F407": "Dahua", "4C11BF": "Dahua", "585B69": "Dahua", "6C1C71": "Dahua", "9002A9": "Dahua",
	"9C1463": "Dahua", "A0BD1D": "Dahua", "B44C3B": "Dahua", "BC325F": "Dahua", "C0395A": "Dahua",
	"D4430E": "Dahua", "E4246C": "Dahua", "F4B1C2": "Dahua",
	"48EA63": "Uniview", "6C6007": "Uniview", "C47905": "Uniview", "D468AA": "Uniview",
	"00166C": "Samsung-Techwin",

	// === 虚拟化 / 服务器 / NAS ===
	"000569": "VMware", "000C29": "VMware", "001C14": "VMware", "005056": "VMware",
	"00155D": "Hyper-V",
	"080027": "VirtualBox", "0A0027": "VirtualBox",
	"00163E": "Xen",
	"001132": "Synology", "001133": "Synology", "9009D0": "Synology",
	"00089B": "QNAP", "245EBE": "QNAP",
	"002590": "Supermicro", "0CC47A": "Supermicro", "AC1F6B": "Supermicro",
	"001422": "Dell", "001EC9": "Dell", "14FEB5": "Dell", "180373": "Dell", "24B6FD": "Dell",
	"549F35": "Dell", "842B2B": "Dell", "B82A72": "Dell", "D4BED9": "Dell", "F8BC12": "Dell",
	"0017A4": "HP/HPE", "001F29": "HP/HPE", "0025B3": "HP/HPE", "1C98EC": "HP/HPE",
	"2C44FD": "HP/HPE", "3C4A92": "HP/HPE", "645106": "HP/HPE", "941882": "HP/HPE", "DC4A3E": "HP/HPE",
	"00096B": "IBM/Lenovo", "001A6B": "Lenovo", "0021CC": "Lenovo", "40B034": "Lenovo",
	"507B9D": "Lenovo", "54E1AD": "Lenovo", "98FA9B": "Lenovo", "C85B76": "Lenovo", "E86A64": "Lenovo",

	// === 打印机 ===
	"000048": "Epson", "0026AB": "Epson", "64EB8C": "Epson", "F82551": "Epson",
	"000085": "Canon", "001E8F": "Canon", "180CAC": "Canon", "2C9EFD": "Canon", "84BA3B": "Canon",
	"001BA9": "Brother", "008077": "Brother", "30055C": "Brother", "3C2AF4": "Brother", "D89EF3": "Brother",
	"0000AA": "Xerox", "9C934E": "Xerox",
	"000074": "Ricoh", "002673": "Ricoh",

	// === 常见终端 / 芯片 / IoT ===
	"000393": "Apple", "001CB3": "Apple", "14109F": "Apple", "28CFE9": "Apple", "3C15C2": "Apple",
	"406C8F": "Apple", "60F81D": "Apple", "70DEE2": "Apple", "7CD1C3": "Apple", "88665A": "Apple",
	"A483E7": "Apple", "ACBC32": "Apple", "BC52B7": "Apple", "D0817A": "Apple", "F01898": "Apple",
	"0002B3": "Intel", "001517": "Intel", "001B21": "Intel", "001E67": "Intel", "0022FA": "Intel",
	"3C970E": "Intel", "4851B7": "Intel", "5C514F": "Intel", "6805CA": "Intel", "84A6C8": "Intel",
	"A0369F": "Intel", "B49691": "Intel", "D43D7E": "Intel", "F8633F": "Intel",
	"009EC8": "Xiaomi", "0C1DAF": "Xiaomi", "14F65A": "Xiaomi", "286C07": "Xiaomi", "3480B3": "Xiaomi",
	"50642B": "Xiaomi", "640980": "Xiaomi", "742344": "Xiaomi", "7C1DD9": "Xiaomi", "9CFAF3": "Xiaomi",
	"C40BCB": "Xiaomi", "D4970B": "Xiaomi", "F0B429": "Xiaomi",
	"B827EB": "Raspberry Pi", "DCA632": "Raspberry Pi", "E45F01": "Raspberry Pi", "28CDC1": "Raspberry Pi",
	"240AC4": "Espressif(IoT)", "30AEA4": "Espressif(IoT)", "84F3EB": "Espressif(IoT)", "A4CF12": "Espressif(IoT)",
	"CC50E3": "Espressif(IoT)", "ECFABC": "Espressif(IoT)",
	"001377": "Samsung", "38AA3C": "Samsung", "5001BB": "Samsung", "8C7712": "Samsung", "D022BE": "Samsung",
	"001D0F": "ASUSTek", "10BF48": "ASUSTek", "1C872C": "ASUSTek", "2C56DC": "ASUSTek", "40167E": "ASUSTek",
}

// normalizedOUI 初始化时移除示例键中的意外空格，确保 100% 精确匹配。
var normalizedOUI = func() map[string]string {
	m := make(map[string]string, len(ouiVendors))
	for k, v := range ouiVendors {
		clean := strings.ToUpper(strings.ReplaceAll(strings.ReplaceAll(k, " ", ""), ":", ""))
		m[clean] = v
	}
	return m
}()

// LookupVendor 根据 MAC 地址查询厂商名称，支持 AA:BB:CC:DD:EE:FF 或 AA-BB-CC-DD-EE-FF。
func LookupVendor(mac string) string {
	clean := strings.ToUpper(mac)
	clean = strings.NewReplacer(":", "", "-", "", ".", "", " ", "").Replace(clean)
	if len(clean) < 6 {
		return ""
	}
	if v, ok := normalizedOUI[clean[:6]]; ok {
		return v
	}
	// 判断是否为本地管理 MAC（U/L 位为 1，常见于随机 MAC / 虚拟网卡）
	if b, err := net.ParseMAC(mac); err == nil && len(b) == 6 && (b[0]&0x02) != 0 {
		return "私有/虚拟MAC"
	}
	return ""
}

// GuessDeviceType 根据网关标记、厂商、主机名与特征开放端口推测内网设备类型。
func GuessDeviceType(isGateway bool, vendor, hostname string, openPorts []int) string {
	vl := strings.ToLower(vendor)
	hl := strings.ToLower(hostname)
	hasPort := func(p int) bool {
		for _, op := range openPorts {
			if op == p {
				return true
			}
		}
		return false
	}

	if isGateway {
		return "路由器/网关"
	}
	switch {
	case strings.Contains(vl, "hikvision") || strings.Contains(vl, "dahua") || strings.Contains(vl, "uniview") || strings.Contains(vl, "axis") || strings.Contains(vl, "techwin"):
		return "监控/NVR"
	case hasPort(554) || hasPort(8000) && (strings.Contains(hl, "ipc") || strings.Contains(hl, "nvr") || strings.Contains(hl, "cam") || strings.Contains(hl, "dvr")):
		return "监控/NVR"
	case strings.Contains(vl, "synology") || strings.Contains(vl, "qnap") || strings.Contains(hl, "nas"):
		return "存储 NAS"
	case strings.Contains(vl, "epson") || strings.Contains(vl, "canon") || strings.Contains(vl, "brother") || strings.Contains(vl, "xerox") || strings.Contains(vl, "ricoh") || hasPort(9100):
		return "打印机"
	case strings.Contains(vl, "vmware") || strings.Contains(vl, "hyper-v") || strings.Contains(vl, "virtualbox") || strings.Contains(vl, "qemu") || strings.Contains(vl, "xen"):
		return "虚拟机/VM"
	case strings.Contains(vl, "cisco") || strings.Contains(vl, "h3c") || strings.Contains(vl, "ruijie") || strings.Contains(vl, "juniper") || strings.Contains(vl, "aruba"):
		return "交换机/网络设备"
	case strings.Contains(vl, "fortinet") || strings.Contains(vl, "sangfor") || strings.Contains(hl, "fw") || strings.Contains(hl, "firewall"):
		return "防火墙/安全设备"
	case strings.Contains(vl, "tp-link") || strings.Contains(vl, "mikrotik") || strings.Contains(vl, "ubiquiti") || strings.Contains(vl, "netgear") || strings.Contains(vl, "d-link") || strings.Contains(vl, "tenda") || strings.Contains(vl, "mercury") || strings.Contains(vl, "linksys"):
		return "路由器/AP"
	case strings.Contains(vl, "espressif"):
		return "物联网设备"
	case strings.Contains(vl, "huawei") && (hasPort(22) || hasPort(23)):
		return "网络设备"
	case strings.Contains(vl, "supermicro") || (hasPort(22) && !hasPort(3389) && !hasPort(445)):
		return "服务器/Linux"
	case hasPort(3389) || hasPort(445):
		return "Windows 主机"
	case strings.Contains(vl, "raspberry"):
		return "开发板/网关"
	case strings.Contains(vl, "apple") || strings.Contains(vl, "xiaomi") || strings.Contains(vl, "samsung"):
		return "终端/移动设备"
	case hasPort(80) || hasPort(443):
		return "Web 设备"
	case strings.Contains(vl, "dell") || strings.Contains(vl, "hp") || strings.Contains(vl, "lenovo") || strings.Contains(vl, "intel") || strings.Contains(vl, "asus"):
		return "PC/服务器"
	default:
		return "未知设备"
	}
}
