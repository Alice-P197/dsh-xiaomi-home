# 小米智能家居 · DSH 插件

> 在 DeepSeek Harness 的左侧边栏里扫码登录米家账号，**自动发现并控制局域网里的全部小米设备**：灯具开关/亮度/色温、摄像头实时画面与录像、任意 MIoT 设备的通用属性读写。
>
> 隐私优先：本地桥接只监听 `127.0.0.1`、出站域名白名单、凭据 AES-256-GCM 加密落盘、摄像头画面仅在你显式打开时产生。

[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)
[![DSH](https://img.shields.io/badge/DSH-%E6%8F%92%E4%BB%B6%E5%B8%82%E5%9C%BA-blue)](https://github.com/topics/dsh-plugin)

## 功能特性

- **扫码登录**：用米家 App 扫描二维码完成授权，会话加密保存在本机，之后打开即用；
- **自动发现设备**：登录后自动从账户同步全部设备，并用局域网广播扫描修正 IP、标记在线状态——**不写死任何设备型号**；
- **设备控制**：
  - 灯具：开关、亮度、色温、RGB 颜色（支持彩光的灯）；
  - 任意 MIoT 设备：按官方 **MIoT spec** 解析每个属性的可读名称/格式/枚举，读写任意属性；
- **摄像头**：实时画面（go2rtc 转接，数字放大/平移）、抓拍、录像、录像管理（打开文件夹/删除）；
- **Agent 工具**：`xiaomi_devices` / `xiaomi_control` / `xiaomi_camera` / `xiaomi_login`——可以直接对 AI 说「打开客厅的灯」「拍一张照片」；
- **中英文界面**：跟随 DSH 语言设置。

## 蓝牙传感器（v1.1.0）

局域网 miIO 永远看不到 BLE 传感器——它们没有 ip、没有 token，所以 `xiaomi_devices` 里始终是离线状态。v1.1.0 给它们加了一条独立通路：直接连蓝牙读 GATT。

面板上这类设备会显示为带「点击读取」的卡片，按需读取；模型侧通过 `xiaomi_sensors` 工具读取。

### 为什么不需要 beaconkey

实测（米家温湿度计 3 / `MJWSD05MMC`）设备广播只有 **11 字节身份信息**（帧控制 + 产品 ID + 计数器 + MAC），**不含任何读数**，因此不存在"解密广播"这回事；云端 `/v2/device/beaconkey` 等路径也返回 404。真正的读数在私有服务 `ebe0ccb0-7a0a-4b0c-8a1a-6ff2997da3a6` 的特征 `ebe0ccc1-…` 上，**一次普通 GATT 读即可，无需任何密钥**：

```
[0:2] 温度 int16 LE，0.01 °C
[2]   湿度 uint8，%
[3:5] 电池电压 uint16 LE，mV
```

### 依赖与配置

需要 Python 3 与 `bleak`：

```bash
pip install bleak
```

解释器按 `XIAOMI_BLE_PYTHON` → `PYTHON` → `python` → `python3` 依次探测；都不成立时 BLE 功能降级为不可用，其余功能不受影响。

扫描窗口默认 25 秒（`XIAOMI_BLE_SCAN_SECONDS` 可调）：传感器按分钟级占空比广播并休眠，窗口太短会频繁扑空。

### 隐私与 MAC

**代码中不保存任何设备 MAC。** 读取时使用的 MAC 来自扫码登录后从米家云拉取的设备列表（`blt.*` 记录的 `mac` 字段），未登录则无从获得。仓库内的示例一律为占位符 `AA:BB:CC:DD:EE:FF`。

### 已知限制

- Windows WinRT 后端**必须先扫描再连接**，直接用 MAC 会报 device not found。
- 传感器休眠时读不到，属正常现象，稍后重试或按一下设备按键。
- 目前只实现温湿度计（`MJWSD05MMC` / LYWSD03MMC 系列）的帧格式；体脂秤等其它 BLE 设备协议不同，暂不支持。


## 安装

### 方式一：插件市场安装（推荐）

1. 打开 DeepSeek Harness，点击左侧边栏的 **「插件市场」**；
2. 在搜索框输入 **`小米`** 或 **`xiaomi`**，找到 **「小米智能家居」**（仓库 `dsh-xiaomi-home`）；
3. 点击 **安装**，等待下载完成；
4. 在 **插件管理** 中确认 `@local/xiaomi-home` 已 **启用**；
5. 刷新应用（`Ctrl+R`），左侧边栏会出现 **「小米智能家居」** 入口。

### 方式二：手动安装 Bundle

1. 从 [Releases](https://github.com/Alice-P197/dsh-xiaomi-home/releases) 下载 `xiaomi-home-1.0.0.tgz`；
2. 打开 DSH **插件管理** → **安装 Bundle** → 选择该 tgz 文件；
3. 启用插件 → 刷新应用。

## 使用

1. 点击左侧边栏 **「小米智能家居」**，首次打开会**自动显示登录二维码**；
2. 用手机 **米家 App** 扫码确认；
3. 登录后设备卡片会自动出现（灯、摄像头、家电、传感器……）；
4. 点卡片上的 **「更多属性」** 查看/修改该设备的所有可读/可写属性；
5. 摄像头卡片点 **「实时画面」** 查看实况，可放大/平移/抓拍/录像。

### 关于「实时画面」

摄像头画面由 **go2rtc**（可选组件）把小米 P2P 流转换为本地画面：

```yaml
# go2rtc.yaml 示例（把设备 token 填好即可）
api:
  listen: ":1984"
xiaomi:
  "<米家账号uid>": "<米家账号 passToken>"
streams:
  camera: xiaomi://<米家账号uid>:cn@<摄像头局域网IP>?did=<设备did>&model=<摄像头型号>
```

插件面板默认连接 `http://127.0.0.1:1984`，可在插件配置里修改。

## 安全与隐私

| 措施 | 说明 |
| --- | --- |
| 只监听回环 | 本地桥接只绑定 `127.0.0.1`，拒绝任何非回环地址 |
| DNS 重绑定防护 | 每个请求校验 `Host` 头 |
| CSRF/CORS 防护 | 显式 `Origin` 白名单，写操作需要短期 CSRF token 或桥密钥 |
| 凭据加密 | 会话与设备 token 以 AES-256-GCM 加密落盘，密钥保存在 DSH 凭据库 |
| 出站白名单 | 仅允许访问小米官方域名（`*.mi.com` / `*.xiaomi.com`） |
| 画面按需产生 | 摄像头画面仅在显式打开时生成；录像默认 24 小时 TTL + 一键删除 |
| 日志脱敏 | 日志与错误响应不包含任何 token/账号信息 |

## 配置项

| 配置 | 默认值 | 说明 |
| --- | --- | --- |
| `autoStartBridge` | `true` | 插件启用时自动拉起本地桥接 |
| `go2rtcUrl` | `http://127.0.0.1:1984` | go2rtc 地址 |
| `ffmpegPath` | `ffmpeg` | 录像用 ffmpeg 路径 |
| `recordTtlHours` | `24` | 录像保留时长（小时） |
| `allowedOrigins` | DSH 默认 | 允许访问桥接的页面 Origin |

## 已知限制

- **物理云台（PTZ）**：部分型号固件不暴露云台接口，本插件提供的是画面上的**数字放大/平移**；物理转动需要设备本身支持；
- **双向语音**：小米摄像头语音对讲走加密 P2P 通道（米家 App 专用），本插件不支持从本地向摄像头播放语音；
- **摄像头型号差异**：不同型号可用的属性/功能不同，以实际探测结果为准。

## 开发

```
index.js        Host 插件入口（桥接生命周期 + 4 个 Agent 工具）
client.js       侧边栏面板 UI（React，跟随 DSH 主题/语言）
lib/bridge.js   本地 HTTP 桥（安全边界）
lib/xiaomi-cloud.js  小米云登录与签名
lib/miio.js     miIO 局域网协议
lib/devices.js  通用 MIoT 属性探测/读写
lib/go2rtc.js   摄像头流（可选）
lib/store.js    加密存储
```

## 许可

[MIT](LICENSE)。本项目为社区开源项目，与小米官方无关。
