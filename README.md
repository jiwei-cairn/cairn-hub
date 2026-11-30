<div align="center">

# cairn-hub

**积微 Cairn · 发布与市场服务端**

[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](./LICENSE)

</div>

---

## 定位

积微 Cairn 的云端枢纽：设备 OTA 拉取的静态源、平台的认证发布入口、市场目录服务。

```
平台（升级和发布带业务账户，市场公开） ──► cairn-hub ──► 设备（静态 Pull）
```

`GET /cairn/**` 仍是静态文件（支持 Range）。升级和发布要业务账户，市场公开。
清单由认证推送后在服务端自动重建。

## 当前状态：Phase 1 完成

| 能力 | 说明 |
|---|---|
| `GET /cairn/**` | 静态托管（原生 Range 断点续传），设备侧零改动 |
| `POST /publish` | **发布服务包**：业务账户 → 验包 → 冲突规则（同四元组同内容幂等 / 异内容拒绝）→ 内容签名重签 manifest → 落位 → 自动重扫 |
| `POST /publish-product` | **发布产品套件**：同一业务账户 → 验格式（manifest-only ZIP）→ 引用完整性 → 冲突规则 → 落位 → 重扫 |
| `GET /cairn/**` | **远程升级**：同一业务账户。静态文件，支持 Range |
| `GET /v1/market/**` | **市场下载**：公开，不校验账户 |
| `POST /rescan` | 业务账户下重扫：全量重建三份 index.json |
| 故障注入 | `hub.yaml` 里 `faults: true` 后，`?fault=bad-hash\|corrupt\|slow\|500`（仅开发验证） |

## 快速上手

> ⚠ **构建务必带 `-o`**：入口是 `package main`，裸执行 `go build` 会产出
> `main.exe`，与 `cairn-hub.exe` 并存后极易启动到旧文件。用 `make build` 最稳。

```bash
# 0. 构建（唯一产物：cairn-hub）
make build

# 1. 启动。参数在 hub.yaml，不使用命令行。
#    工作目录没有 hub.yaml 时，会生成一份默认配置再启动。
./cairn-hub
# 管理页：http://127.0.0.1:8090/admin/
# 管理员口令每次启动重新生成，只写在 hub-data/admin.token，不打印口令本身。
# hub.yaml 的 adminToken 留空才是这个行为；填写后口令固定，且不写 admin.token。
# 页内完成：发布服务包和产品、添加 / 停用业务账户、重扫、重签全部包

# 业务流程验证（平台尚未填写业务账户时）：把 hub.yaml 的 anonPublish 改为 true。
# 仅限联调，生产必须保持 false。市场下载始终公开。

# 启动后确认对端版本（应返回 JSON，含 apiVersion）
curl -s http://127.0.0.1:8090/healthz
# {"status":"ok","server":"cairn-hub","apiVersion":1,"endpoints":[...],"anonymous":false}
```

## 认证与信任模型

```
管理员
  每次启动更换口令，只能打开 /admin/，在这里添加业务账户

业务账户
  用户名 + 口令 + 内容公钥（创建/重置时一并交付），填在平台「设置 → 业务账户与内容公钥」
  可远程升级（GET /cairn/**）、发布软件、发布产品、重扫
  不能打开管理页

市场
  GET /v1/market/** 公开（核验市场包签名同样需要导入内容公钥）
```

- **内容签名**留在 Hub 内部：发布时自动签名，私钥不出现在管理页；
  公钥随业务账户创建/重置一次性交付，`/healthz` 不再公开公钥；
- **密钥轮换**：删除 `hub-data/content.key`（连同 `.keyid` / `.pub`）后重启即生成新钥匙，
  再到管理页点「重签全部包」把存量包换成新签名；设备侧须先信任新公钥；
- **私钥纪律**（§12）：`hub-data/` 不入库、私钥绝不经网络发送；不提供 `--skip-verify`；
- **生产 TLS**：`hub.yaml` 的 `tlsCert` / `tlsKey`，或反向代理终止。

## 目录

| 路径 | 职责 |
|---|---|
| `main.go` | 唯一入口，从 hub.yaml 读取启动参数 |
| `internal/config` | hub.yaml 的查找、生成与解析 |
| `internal/server` | HTTP 服务与管理页 |
| `internal/ingest` | 验包、冲突判定、内容签名、清单重建 |
| `internal/hubstore` | 业务账户（SQLite） |
| `internal/keys` | 内容签名密钥（私钥不出服务器；公钥随账户交付） |
| `internal/admintoken` | 管理页口令（每次启动更换） |
| `hub.yaml` | 启动参数。工作目录没有该文件时自动生成，可能含管理口令，不入库 |
| `hub-data/` | 本机运行数据，首次启动生成，不入库 |

## 依赖

- `internal/pack`、`internal/trust`：包格式与内容签名，随本程序一起编译。成熟后再抽成独立包
- `gopkg.in/yaml.v3`：读取 hub.yaml
- `gorm.io/gorm` + `github.com/glebarez/sqlite`：业务账户存储（纯 Go，无 CGO）

## Roadmap

- **Phase 2**：服务器包管理（列表 / 删除）、发布历史
- **M3**：市场目录（products 域真实生成已完成；编排安装语义与平台侧套件管理随 M3 落地）

## 目录与清单规范

见 `cairn-platform/docs/upgrade/ota-server.md`。
