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
| `POST /publish` | **发布服务包**：出示准入证书 → 验包 → 冲突规则（同四元组同内容幂等 / 异内容拒绝）→ 内容签名重签 manifest → 落位 → 自动重扫 |
| `POST /publish-product` | **发布产品套件**：同一张证书 → 验格式（manifest-only ZIP）→ 引用完整性 → 冲突规则 → 落位 → 重扫 |
| `GET /v1/market/**` | **市场下载**：同一张证书。设备远程升级仍走公开的 `GET /cairn/**` |
| `POST /rescan` | 同一张证书下重扫：全量重建三份 index.json |
| 故障注入 | 启动加 `-faults` 后，`?fault=bad-hash\|corrupt\|slow\|500`（仅开发验证） |

## 快速上手

> ⚠ **构建务必带 `-o`**：入口是 `package main`，裸执行 `go build` 会产出
> `main.exe`，与 `cairn-hub.exe` 并存后极易启动到旧文件。用 `make build` 最稳。

```bash
# 0. 构建（唯一产物：cairn-hub）
make build

# 1. 启动（密钥和注册库落在 -data，首次自动生成）
./cairn-hub -root ./ota-root -addr :8090 -data ./hub-data
# 管理页：http://127.0.0.1:8090/admin/
# 口令在首次启动日志里，并写入 hub-data/admin.token
# 页内完成：查看两把公钥、发布服务包和产品、签发 / 吊销准入证书、重扫

# 业务流程验证（平台尚未导入证书时）：-anon-publish 跳过写入口认证。
# 仅限联调，生产禁止。
make run-anon

# 启动后确认对端版本（应返回 JSON，含 apiVersion）
curl -s http://127.0.0.1:8090/healthz
# {"status":"ok","server":"cairn-hub","apiVersion":1,"endpoints":[...],"anonymous":false}
```

## 认证与信任模型

```
平台导入 hub 签发的准入证书（X-Cairn-Cert）
  签名有效 + 未过期 + 未吊销 + 是当前这张 → 可发布软件、发布产品、下载市场

设备远程升级
  GET /cairn/** 仍是公开静态文件；包和清单用内容密钥签名
```

- **密钥分离**：身份根密钥只签发准入证书；内容签名密钥只签包和清单；
- **私钥纪律**（§12）：`hub-data/` 不入库、私钥绝不经网络发送；不提供 `--skip-verify`；
- **轮换**：信任列表只增不删，内容密钥轮换 = 新增 keyId + 双签过渡；
- **生产 TLS**：`-tls-cert/-tls-key` 或反向代理终止。

## 目录

| 路径 | 职责 |
|---|---|
| `main.go` | 唯一入口 |
| `internal/server` | HTTP 服务与管理页 |
| `internal/ingest` | 验包、冲突判定、内容签名、清单重建 |
| `internal/enroll` | 签发准入证书并登记 |
| `internal/hubstore` | 平台注册与吊销（SQLite） |
| `internal/keys` | 身份根密钥与内容签名密钥 |
| `internal/admintoken` | 管理页口令（与准入证书分开） |
| `hub-data/` | 本机运行数据，首次启动生成，不入库 |

## 依赖

- [cairn-pkg](https://github.com/jiwei-cairn/cairn-pkg)：格式与信任契约库（`pack` + `trust`）

## Roadmap

- **Phase 2**：服务器包管理（列表 / 删除）、发布历史
- **M3**：市场目录（products 域真实生成已完成；编排安装语义与平台侧套件管理随 M3 落地）

## 目录与清单规范

见 `cairn-platform/docs/upgrade/ota-server.md`。
