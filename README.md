<div align="center">

# cairn-hub

**积微 Cairn · 发布与市场服务端**

[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](./LICENSE)

</div>

---

## 定位

积微 Cairn 的云端枢纽：设备 OTA 拉取的静态源、平台的认证发布入口、市场目录服务。

```
平台（发布 / 市场请求，签名） ──► cairn-hub ──► 设备（静态 Pull，零改动）
```

设备侧零改动：`GET /cairn/**` 仍为纯静态文件（任何 Nginx/S3/CDN 可替代），
改变的只是**清单怎么来的**——从手工维护变为认证推送 + 服务端自动重建。

## 当前状态：Phase 1 完成

| 能力 | 说明 |
|---|---|
| `GET /cairn/**` | 静态托管（原生 Range 断点续传），设备侧零改动 |
| `POST /publish` | **认证发布服务包**（scope: publish-package）：平台身份证书 + 请求签名（防篡改/防重放）→ 验包 → 冲突规则（同四元组同内容幂等 / 异内容拒绝）→ 内容签名重签 manifest → 落位 → 自动重扫 |
| `POST /publish-product` | **认证发布产品套件**（scope: publish-suite）：验格式（manifest-only ZIP）→ 引用完整性（引用的服务版本必须已发布）→ 冲突规则 → 落位 → 重扫；`products/index.json` 真实生成（含签名、引用完整性、releasedAt 幂等，无 placeholder） |
| `POST /rescan` | 认证重扫：全量重建三份 index.json（releasedAt 沿用旧值、确定性排序、清单签名） |
| 故障注入 | `?fault=bad-hash\|corrupt\|slow\|500`（开发验证用） |

## 快速上手

> ⚠ **构建务必带 `-o`**：入口是 `package main`，裸执行 `go build` 会产出
> `main.exe`，与 `cairn-hub.exe` 并存后极易启动到旧文件。用 `make build` 最稳。

```bash
# 0. 构建（产物：cairn-hub / cairn-hub-admin / cairn-publish）
make build

# 1. 服务端（密钥/注册库落 -data，自动生成）
./cairn-hub -root ./ota-root -addr :8090 -data ./hub-data

# 业务流程验证（暂无认证）：平台发布按钮接入前，可临时用 -anon-publish
# 跳过写入口认证 —— 仅限联调，生产禁止。
make run-anon

# 启动后确认对端版本（新版应返回 JSON，含 apiVersion）
curl -s http://127.0.0.1:8090/healthz
# {"status":"ok","server":"cairn-hub","apiVersion":1,"endpoints":[...],"anonymous":true}
# 若这里是 404 或纯文本 → 跑的是旧二进制（devserver 或 Phase 0 种子版）

# 2. 查看密钥（内容公钥 + keyId 需编译进设备侧信任列表）
./cairn-hub-admin -data ./hub-data init

# 3. 登记 enrolled 平台（平台本地生成密钥对，只登记公钥）
go run ./cmd/cairn-hub-admin -data ./hub-data enroll \
  -name site-01 -scopes publish-package,market -pubkey @platform.pub -out cert.json

# 4. 发布（CI 或手工；平台 Phase 3 起在界面上一键完成）
go run ./cmd/cairn-publish -hub http://127.0.0.1:8090 \
  -cert cert.json -key platform.key -pkg demo-1.0.0-linux-amd64.cairnpkg

# 5. 吊销（即刻生效）
go run ./cmd/cairn-hub-admin -data ./hub-data revoke -name site-01
```

## 认证与信任模型

```
写路径：平台 → POST /publish
  证书（X-Cairn-Cert）→ 根签名 + 有效期 → 吊销（注册表）→ scopes → 请求签名（时间窗 ±5min）

读路径：服务端 → 设备
  落位包经内容密钥重签 manifest（F4）；services/index.json 附清单签名；
  设备侧经编译内置的信任列表验签（cairn-platform internal/api/trustlist.go）
```

- **密钥分离**：身份根密钥（签发平台证书）与内容签名密钥（签内容）职责不同、轮换节奏不同；
- **私钥纪律**（§12）：绝不入 git、绝不经网络发送；不提供 `--skip-verify`；
- **轮换**：信任列表只增不删，内容密钥轮换 = 新增 keyId + 双签过渡；
- **生产 TLS**：`-tls-cert/-tls-key` 或反向代理终止。

## Roadmap

- **Phase 2**：服务器包管理（列表 / 删除）、发布历史
- **M3**：市场目录（products 域真实生成已完成 ✅；编排安装语义与平台侧套件管理随 M3 落地）

## 依赖

- [cairn-pkg](https://github.com/jiwei-cairn/cairn-pkg)：格式与信任契约库（`pack` + `trust`）

## 目录与清单规范

见 `cairn-platform/docs/upgrade/ota-server.md`。
