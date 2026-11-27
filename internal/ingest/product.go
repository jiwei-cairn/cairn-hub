package ingest

import (
	"archive/zip"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"time"

	"github.com/jiwei-cairn/cairn-hub/internal/pack"
)

/* ═══════════════════ 产品发布（.cairnproduct，scope: publish-suite） ═══════════════════ */

// PublishProduct 发布产品套件：验格式 → 引用完整性（对照当前服务清单）→
// 冲突判定（同名同版本：同 sha 幂等 / 异 sha 拒绝）→ 落位 → 重扫。
//
// 产品包不重签 manifest（在线通道由产品清单签名覆盖；包内 signature 为
// 预留字段），整包 sha 即内容指纹。
func (g *Ingester) PublishProduct(pkgPath string) (*Result, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	m, err := openProductManifest(pkgPath)
	if err != nil {
		return nil, fmt.Errorf("产品包校验失败: %w", err)
	}

	// 引用完整性：对照当前服务清单（最后一次重扫的权威状态）。
	svcSet, err := g.serviceVersionSet()
	if err != nil {
		return nil, err
	}
	for _, r := range m.Services {
		if !svcSet[r.Name+"|"+r.Version] {
			return nil, fmt.Errorf("%w：%s@%s 未在服务器发布（请先发布引用的服务）",
				ErrBrokenRefs, r.Name, r.Version)
		}
	}

	canonical := fmt.Sprintf("%s-%s.cairnproduct", m.Name, m.Version)
	dstDir := filepath.Join(g.CairnDir, "products", m.Name)
	dst := filepath.Join(dstDir, canonical)

	if _, err := os.Stat(dst); err == nil {
		old, err := pack.Sha256File(dst)
		if err != nil {
			return nil, err
		}
		sum, err := pack.Sha256File(pkgPath)
		if err != nil {
			return nil, err
		}
		if old == sum {
			return productResult(dst, m, canonical, true)
		}
		return nil, fmt.Errorf("%w：%s 已存在且内容不同；如需重发请先删除或提升版本号",
			ErrConflict, canonical)
	}

	if err := os.MkdirAll(dstDir, 0o755); err != nil {
		return nil, err
	}
	if err := moveFile(pkgPath, dst); err != nil {
		return nil, err
	}
	if _, err := g.reindex(); err != nil {
		return nil, fmt.Errorf("落位成功但清单重建失败（可经 /rescan 修复）: %w", err)
	}
	return productResult(dst, m, canonical, false)
}

// productResult 从落位文件计算产品发布结果。
func productResult(path string, m *pack.ProductManifest, canonical string, idem bool) (*Result, error) {
	sum, err := pack.Sha256File(path)
	if err != nil {
		return nil, err
	}
	st, err := os.Stat(path)
	if err != nil {
		return nil, err
	}
	return &Result{
		Name: m.Name, Version: m.Version,
		Canonical: "products/" + m.Name + "/" + canonical,
		Sha256:    sum, SizeBytes: st.Size(), Idempotent: idem,
	}, nil
}

// openProductManifest 打开并校验 .cairnproduct
// （严格：ZIP 仅含 manifest.json 一个条目且必须为首——H3：不携带二进制）。
func openProductManifest(path string) (*pack.ProductManifest, error) {
	zr, err := zip.OpenReader(path)
	if err != nil {
		return nil, err
	}
	defer zr.Close()
	if len(zr.File) == 0 || zr.File[0].Name != "manifest.json" {
		return nil, fmt.Errorf("manifest.json 不是首条目")
	}
	if len(zr.File) != 1 {
		return nil, fmt.Errorf("产品包只允许 manifest.json 一个条目（H3：不携带二进制），实际 %d 个", len(zr.File))
	}
	rc, err := zr.File[0].Open()
	if err != nil {
		return nil, err
	}
	defer rc.Close()
	data, err := io.ReadAll(io.LimitReader(rc, 1<<20))
	if err != nil {
		return nil, err
	}
	m := new(pack.ProductManifest)
	if err := json.Unmarshal(data, m); err != nil {
		return nil, err
	}
	if err := m.Validate(); err != nil {
		return nil, err
	}
	return m, nil
}

// serviceVersionSet 当前服务清单的 name|version 集合（最后一次重扫的权威状态）。
func (g *Ingester) serviceVersionSet() (map[string]bool, error) {
	raw, err := os.ReadFile(filepath.Join(g.CairnDir, "services", "index.json"))
	if err != nil {
		if os.IsNotExist(err) {
			return map[string]bool{}, nil
		}
		return nil, err
	}
	si, err := pack.ParseServicesIndex(raw)
	if err != nil {
		return nil, err
	}
	set := make(map[string]bool, len(si.Packages))
	for _, e := range si.Packages {
		set[e.Name+"|"+e.Version] = true
	}
	return set, nil
}

// inspectProduct 读产品包清单，生成产品清单条目（url 相对 products/index.json）。
// 同时返回 manifest 供引用完整性检查。
func inspectProduct(path string) (*pack.ProductEntry, *pack.ProductManifest, error) {
	m, err := openProductManifest(path)
	if err != nil {
		return nil, nil, err
	}
	st, err := os.Stat(path)
	if err != nil {
		return nil, nil, err
	}
	sum, err := pack.Sha256File(path)
	if err != nil {
		return nil, nil, err
	}
	return &pack.ProductEntry{
		Name: m.Name, Version: m.Version,
		URL:         filepath.ToSlash(mustRel(filepath.Dir(filepath.Dir(path)), path)),
		Sha256:      sum,
		SizeBytes:   st.Size(),
		DisplayName: m.DisplayName, Author: m.Author, Description: m.Description, Tags: m.Tags,
		ReleasedAt: time.Now().UTC(), Notes: m.ReleaseNotes,
		Services: m.Services, // 市场渲染与 M3 安装解析用
	}, m, nil
}
