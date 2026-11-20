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

## 当前状态：Phase 0 种子

自 cairn-platform `cmd/devserver` 迁入的服务器侧逻辑：

| 能力 | 说明 |
|---|---|
| `GET /cairn/**` | 静态托管（原生 Range 断点续传） |
| `POST /publish` | 上传 `.cairnpkg` → 校验 → 规范命名落位 → 自动重扫三份 index.json |
| `POST /rescan` | 手动重扫 |
| 故障注入 | `?fault=bad-hash\|corrupt\|slow\|500`（开发验证用） |

## Roadmap

- **Phase 1**：平台身份证书（ed25519 迷你证书 + scopes）、请求验签、吊销、
  内容签名（F4 激活）、enrollment、发布冲突规则（同四元组同内容幂等 / 异内容拒绝）
- **Phase 2**：服务器包管理（列表 / 删除）、发布历史
- **M3**：市场目录（products 域转正，`.cairnproduct` 发布 + 引用校验）

## 依赖

- [cairn-pkg](https://github.com/jiwei-cairn/cairn-pkg)：`.cairnpkg` 格式与信任契约库（本仓消费其 `pack` 包，Phase 1 起消费 `trust` 包）

## 目录与清单规范

见 `cairn-platform/docs/upgrade/ota-server.md`。
