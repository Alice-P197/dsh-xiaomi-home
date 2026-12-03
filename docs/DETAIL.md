# Xiaomi Home（小米智能家居）· DETAIL

> 在 DSH 左侧边栏内，用扫码登录安全控制你的小米智能家居设备。
> Privacy-hardened control of your Xiaomi smart home directly from the DSH left sidebar.

---

## 一、简介 / Overview

本插件让你**无需把账号密码交给任何中间服务**，即可在本机控制米家设备：

- **设备控制**：灯具开关、亮度、色温（miIO 局域网直连，走 UDP 54321，数据不出家庭局域网）
- **摄像头**：实时画面（MJPEG <img>）、抓拍一帧、按秒录像；流媒体经本机 go2rtc（可选组件）转接
- **登录**：小米云扫码登录（登录会话仅存本机，加密落盘）
- **双入口**：左侧边栏面板（人用）+ Host Agent 工具（模型可直接调：`xiaomi_login` / `xiaomi_devices` / `xiaomi_control` / `xiaomi_camera`）
- **多语言**：中文 / English

This plugin controls your Mi Home devices without handing credentials to any third-party service:

- LAN device control via the miIO protocol (UDP 54321, stays inside your home network)
- Camera live view, snapshot and local recordings via an optional local go2rtc component
- QR login against the Xiaomi cloud; the session is encrypted and stored only on this machine
- Two entry points: a left-sidebar panel and Host agent tools
- Bilingual UI (简体中文 / English)

## 二、安全与隐私架构 / Security & Privacy

本插件按「本地优先、最小暴露」设计，隐患面收窄到本机回环接口：

| 层面 Layer | 措施 / Control |
| --- | --- |
| 网络暴露 | 桥接服务只监听 `127.0.0.1:1985`；拒绝绑定任何非回环地址 |
| DNS 重绑定 | 每个请求校验 Host 头 ∈ {127.0.0.1, localhost, [::1]}，否则 400 |
| 跨站请求 | CORS Origin 白名单（默认 DSH GUI 来源）；Preflight 拦截恶意页面，响应回显允许来源、绝不用 `*` |
| 写操作 | 浏览器帧（携带合法 Origin）免 key；无 Origin 的调用必须带 `X-Bridge-Key`（Host 侧凭据库持有），否则 401 |
| 出站 | 云 API 只允许 `*.mi.com / *.xiaomi.com / *.io.mi.com`（代码内白名单按域名放行，杜绝 SSRF） |
| 凭证存储 | 桥接加密密钥存 DSH 凭据库（`ctx.credentials`）；会话密文（AES-256-GCM）落盘并带最小权限，密钥与密文不在同一文件 |
| 日志与报错 | 审计日志只含 方法/路由/状态码/耗时；响应错误体通用化，不泄露堆栈与内部信息 |
| 接口限流 | 扫码登录相关端点限速（如 5 次/15 分钟），防爆破 |
| 媒体隐私 | 画面/快照/录像**仅在显式请求时**产生；录像默认 TTL 24 小时自动清理，支持一键删除 |

The bridge is loopback-only with Host-header pinning against DNS rebinding, a CORS Origin allowlist (never `*`), a write-key for non-browser callers, a domain allowlist for outbound cloud calls, encrypted-at-rest credentials (AES-256-GCM, key in the DSH vault), rate-limited QR endpoints, sanitized logs and generic error bodies. Camera frames, snapshots and recordings are only produced on explicit requests; recordings auto-expire (TTL 24h default) and can be deleted in one click.

### 数据流 / Data flow

```
米家 App 扫码 ──┬──> 小米云 (直连, 域名白名单)
               └──> 本地桥 (127.0.0.1:1985) ──> AES-256-GCM 加密存本机
面板/Agent 工具 ──> 本机桥 ──> 局域网设备 (miIO) / go2rtc (127.0.0.1:1984, 可选)
```

没有任何代理、没有云端中转、没有遥测。设备令牌只在桥进程内使用，不出现在任何 API 响应、日志或本包源码里。

No proxy, no cloud relay, no telemetry. Device tokens never leave the bridge process nor appear in API responses, logs, or package source.

## 三、功能细节 / Feature details

### 登录 / Sign-in

- 面板点击「扫码登录」→ 显示二维码 → 米家 App 扫码确认 → 自动完成授权并拉取家庭/设备清单
- 会话加密存于本机；`logout` 一键清除
- 未登录时设备控制与摄像头全部拒绝

### 灯具 / Lights

- 开关 `power`、亮度 `brightness`（1–100）、色温 `ct`（1700–6500K，支持时）
- 已适配（真机验证）：`yeelink.light.lamp27`、`yeelink.light.bslamp2`（legacy 协议）、`xiaomi.light.lamp31`（MIoT 协议）
- 其余灯具按设备型号自动走 legacy 或 MIoT 探测，尽力而为

### 摄像头 / Camera

- 实时画面：`GET /api/v1/camera/live`（MJPEG，可设 fps ≤ 4）
- 抓拍：`GET /api/v1/camera/snapshot` 返回 JPEG
- 录像：`POST /api/v1/camera/record {seconds}` → 本地 mp4（ffmpeg 流拷贝，TS→MP4）
- 限制：摄像头为 P2P 设备，画面必须经本机 go2rtc（`GO2RTC_URL`，默认 `http://127.0.0.1:1984`）转接；云台（PTZ）与双向语音在你当前型号上探测不可用，**标记为实验功能**，文档见下。

### 实验功能 / Experimental

- **云台 PTZ**：部分型号固件通过私有 MIoT 接口暴露云台；经探测，常见米家摄像头上无可用通道（无开放端口、服务表为空）。插件保留探测与配置入口，但不能保证任何型号可用。
- **双向语音/摄像头 TTS**：go2rtc 声称支持，但把扬声器/麦克风接到摄像头涉及复杂私有握手，暂缓实现。

## 四、安装 / Installation

1. 在 DSH 插件管理中安装本 bundle（`@local/xiaomi-home`），或 `dsh pm install` 指向本文档所在包。
2. 启用后左侧边栏出现「小米智能家居」入口；Host 自动拉起本地桥（若 `autoStartBridge` 未关闭）。
3. 打开面板 → 扫码登录 → 完成。

前置（可选）：摄像头画面需要本机运行 go2rtc（`go2rtc.yaml` 示例见 README），并把 go2rtc 的流名配置为 `camera`；灯具/开关控制不需要 go2rtc。

## 五、配置 / Configuration

| 环境变量/配置 | 说明 | 默认 |
| --- | --- | --- |
| `BRIDGE_PORT` | 桥端口 | `1985` |
| `GO2RTC_URL` | go2rtc 地址 | `http://127.0.0.1:1984` |
| `FFMPEG_PATH` | ffmpeg 路径（录像用） | `ffmpeg`（PATH） |
| `RECORD_TTL_HOURS` | 录像保留时长 | `24` |
| `ALLOWED_ORIGINS` | 允许的浏览器来源（逗号分隔） | DSH GUI 来源 |
| `XIAOMI_BRIDGE_PORT` | Host 侧桥端口（与上一致） | `1985` |

插件侧 `config` 字段：`autoStartBridge`（默认 true）、`go2rtcUrl`、`ffmpegPath`、`recordTtlHours`、`allowedOrigins`。

## 六、已知限制 / Known limitations

- 摄像头无开放 TCP 端口（纯 P2P）：离开家庭局域网或 go2rtc 未运行时无法取流。
- 彩色指示灯、群组、场景（自动化）不在本版范围内；只做单设备基础控制 + 摄像头。
- 登录状态存于本机；换机/换账号需重新扫码。
- 协议为逆向工程所得，随固件升级可能失效；本插件与小米公司无任何关联（见 LICENSE 免责条款）。

## 七、审计说明 / Auditing

- 本包不含任何真实账号、设备令牌、IP 或家庭信息；所有示例均为测试占位。
- Host 工具与面板共用同一个本地桥，语义一致；无第二条远程通道。
- 建议按需运行 `npm audit`（本包零运行时依赖，`fetch`/`crypto` 均用 Node 内建）。