# Xiaomi Home（小米智能家居）

在 DSH 左侧边栏内，用扫码登录安全控制你的小米智能家居设备：灯具（miIO）、摄像头（go2rtc 转接）、快照与本地录像。隐私第一：桥接只在 `127.0.0.1`、出站域名白名单、凭证加密落盘、媒体只按需产生。

## 功能

- 扫码登录米家账号（会话加密存本机）
- 灯具：开关 / 亮度 / 色温（真机验证 lamp27、bslamp2、lamp31）
- 摄像头：实时画面 / 抓拍 / 录像（需本机 go2rtc，可选）
- 左侧边栏面板 + Host 工具（`xiaomi_login` / `xiaomi_devices` / `xiaomi_control` / `xiaomi_camera`）
- 中英双语

## 安装

插件管理中安装本 bundle 并启用即可。Host 自动拉起本地桥（默认 `127.0.0.1:1985`）。面板 → 扫码登录。

摄像头取流须本机有 go2rtc（推荐 v1.10+）与 ffmpeg。go2rtc 配置示例：

```yaml
api:
  listen: ":1984"
xiaomi:
  "<米家账号uid>": "<米家账号 passToken>"      # 用 token_extractor 等工具获取；仅存本机
streams:
  camera: xiaomi://<米家账号uid>:cn@<摄像头局域网IP>?did=<设备did>&model=<摄像头型号>
```

## 目录结构

```
index.js         Host：桥生命周期 + 4 个 agent 工具
client.js        客户端：左侧边栏面板（React，locale zh/en）
lib/bridge.js    本地 HTTP 桥（安全边界所在，只监听 127.0.0.1）
lib/miio.js      miIO 协议（UDP 54321 直连）
lib/xiaomi-cloud.js  小米云扫码登录与签名 API
lib/devices.js   灯具驱动器（legacy / MIoT）
lib/go2rtc.js    go2rtc 集成（快照/录像/流）
lib/store.js     AES-256-GCM 凭据落盘
```

## 安全速览

- 桥只绑定回环；Host 头白名单防 DNS 重绑定；CORS Origin 白名单，绝不 `*`
- 写操作：浏览器帧免 key，非浏览器调用必须 `X-Bridge-Key`（存 DSH 凭据库）
- 出站仅允许 `*.mi.com / *.xiaomi.com / *.io.mi.com`
- 会话密文 AES-256-GCM；密钥与密文分离；日志/报错不含任何秘密
- 二维码端点限速；录像 TTL 24h 自动清理 + 一键删除

完整细节、实验功能（云台/双向语音）与已知限制见 [docs/DETAIL.md](docs/DETAIL.md)。

## License

MIT。本插件为独立开发，与小米/小米科技有限责任公司无任何关联；协议实现属逆向成果，按现状提供，无任何担保。