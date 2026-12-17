from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
DATA_RAW = ROOT / "data" / "raw"
DATA_PROCESSED = ROOT / "data" / "processed"
OUTPUT = ROOT / "output"
FIGURES = OUTPUT / "figures"
for _p in (DATA_RAW, DATA_PROCESSED, OUTPUT, FIGURES):
    _p.mkdir(parents=True, exist_ok=True)

# Keywords used to turn CISA advisory text into a target-device class.
DEVICE_RULES = [
    ("安全仪表系统", ["safety instrument", "safety controller", "safety system", "triconex",
                      "prosafe", "safety plc", "sis controller", "sil 2", "sil 3"]),
    ("PLC", ["plc", "programmable logic", "simatic", "s7-1200", "s7-1500", "s7-300",
             "s7-400", "controllogix", "compactlogix", "guardlogix", "micrologix", "melsec",
             "modicon", "ac500", "plcnext", "logo!", "slc 5", "plc5", "twincat", "nx102",
             "cx-one", "plc designer", "fatek", "automation direct", "directlogic",
             "horner automation", "s7-200", "s7-1500r", "simatic s7"]),
    ("RTU/保护装置", ["rtu", "remote terminal", "protection relay", "feeder relay",
                    "distance relay", "sel-", "relion", "siprotec", "easergy", "protective relay",
                    "bay controller", "recloser controller"]),
    ("HMI/SCADA", ["hmi", "scada", "historian", "wincc", "factorytalk", "wonderware",
                   "intouch", "ifix", "citect", "aveva", "experion", "kepware", "supervisory",
                   "operator station", "ignition", "movicon", "panelview", "magelis",
                   "operator interface", "distributed control", "dcs", "webaccess", "iview",
                   "diaenergie", "infrasuite", "sppa-t3000", "osisoft", "deltav", "ovation",
                   "centum", "800xa", "cx-supervisor", "supervisor", "ecostruxure"]),
    ("工业软件", ["tia portal", "studio 5000", "rslogix", "gx works", "codesys", "engineering",
                 "configuration software", "autocad", "solidworks", "step 7", "cx-programmer",
                 "softplc", "automation studio", "machine expert", "factorytalk logix",
                 "ecofax", "integrator", "workbench", "project software", "teamcenter",
                 "jt2go", "simcenter", "tecnomatix", "solid edge", "comos", "pads",
                 "cscape", "malcolm", "festo", "arena", "simatic itc", "rtls", "sidis",
                 "mes pc", "third-party components", "software"]),
    ("网络设备/网关", ["gateway", "router", "switch", "firewall", "access point", "wlan",
                      "ruggedcom", "scalance", "cell modem", "protocol converter", "network",
                      "modbus gateway", "ethernet gateway", "moxa", "sinec", "sinema",
                      "telecontrol", "remote connect", "embedded tcp/ip"]),
    ("驱动/运动控制", ["drive", "inverter", "servo", "motion", "vfd", "frequency converter",
                       "sinamics", "powerflex", "servo drive", "motor management"]),
    ("机器人", ["robot", "cobot", "robotic"]),
    ("传感器/仪表", ["sensor", "transmitter", "flow meter", "level transmitter", "pressure transmitter",
                    "temperature transmitter", "meter", "instrument", "field device", "actuator",
                    "valve", "weighing", "analyz"]),
    ("楼宇自动化/安防", ["building", "hvac", "bms", "access control", "cctv", "camera", "video",
                         "fire alarm", "burglar", "intercom", "nvr", "dvr", "door controller",
                         "elevator", "lighting control"]),
    ("电力设备", ["ups", "battery", "charger", "breaker", "substation", "trip", "recloser",
                  "capacitor", "generator", "turbine", "photovoltaic", "solar", "wind",
                  "power meter", "energy storage", "grid", "growatt"]),
]

CWE_GROUPS = {
    "输入验证": ["20", "170", "190", "191", "196", "197", "680", "681", "682", "683", "684"],
    "内存安全": ["119", "120", "121", "122", "125", "193", "416", "476", "787", "805", "822",
             "824", "843", "908", "911", "131"],
    "注入与命令执行": ["77", "78", "88", "89", "90", "91", "93", "94", "917", "943", "74", "78"],
    "认证与权限": ["269", "284", "287", "288", "306", "307", "522", "523", "620", "639", "798",
               "862", "863", "916"],
    "路径与文件操作": ["22", "23", "36", "59", "61", "73", "434", "610", "611", "636", "646"],
    "跨站脚本": ["79", "80", "83", "87", "116"],
    "请求伪造": ["352", "918"],
    "信息泄露": ["200", "209", "312", "319", "532", "538", "548"],
    "拒绝服务": ["400", "401", "404", "405", "770", "772", "835", "1333"],
    "密码学问题": ["295", "310", "326", "327", "328", "347", "759"],
    "反序列化": ["502"],
    "资源与配置": ["250", "276", "732", "798", "1021", "1051"],
}

CWE_NAMES = {
    "20": "输入验证不当", "22": "路径遍历", "77": "命令注入", "78": "操作系统命令注入",
    "79": "跨站脚本", "89": "SQL注入", "94": "代码注入", "119": "内存缓冲区操作不当",
    "120": "缓冲区复制溢出", "121": "栈缓冲区溢出", "122": "堆缓冲区溢出", "125": "越界读取",
    "193": "整数溢出", "200": "敏感信息暴露", "269": "权限管理不当", "284": "访问控制不当",
    "287": "认证机制不当", "306": "缺少认证", "352": "跨站请求伪造", "400": "资源耗尽",
    "416": "释放后使用", "434": "危险文件上传", "476": "空指针解引用", "502": "不可信数据反序列化",
    "522": "凭据保护不足", "611": "XML外部实体", "787": "越界写入", "798": "硬编码凭据",
    "918": "服务端请求伪造", "306": "缺少认证",
}
