package ingest

import (
	"archive/zip"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/jiwei-cairn/cairn-hub/internal/pack"
	"github.com/jiwei-cairn/cairn-hub/internal/trust"
)

// Reindex 全量重扫：重建三份 index.json。
func (g *Ingester) Reindex() (ReindexResult, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.reindex()
}

// reindex 重扫主体。调用方须持有 g.mu。
func (g *Ingester) reindex() (ReindexResult, error) {
	res := ReindexResult{}
	svcDir := filepath.Join(g.CairnDir, "services")
	now := time.Now().UTC()

	// 旧清单的 releasedAt（四元组 → 时间）：沿用旧值，重扫幂等。
	oldReleased := map[string]time.Time{}
	if raw, err := os.ReadFile(filepath.Join(svcDir, "index.json")); err == nil {
		if si, err := pack.ParseServicesIndex(raw); err == nil {
			for _, e := range si.Packages {
				oldReleased[e.Name+"|"+e.Version+"|"+e.Os+"|"+e.Arch] = e.ReleasedAt
			}
		}
	}

	entries := []pack.IndexEntry{} // 非 nil：序列化为 [] 而非 null
	err := filepath.WalkDir(svcDir, func(path string, d os.DirEntry, err error) error {
		if err != nil || d.IsDir() || !strings.HasSuffix(d.Name(), ".cairnpkg") {
			return nil
		}
		e, perr := InspectPkg(path)
		if perr != nil {
			res.Skipped++
			return nil // 坏包跳过并计数，不阻断清单重建
		}
		if old, ok := oldReleased[e.Name+"|"+e.Version+"|"+e.Os+"|"+e.Arch]; ok && !old.IsZero() {
			e.ReleasedAt = old
		}
		entries = append(entries, *e)
		return nil
	})
	if err != nil {
		return res, err
	}

	// 确定性排序：name ↑ → version ↓（semver）→ os → arch。
	sort.Slice(entries, func(i, j int) bool {
		a, b := entries[i], entries[j]
		if a.Name != b.Name {
			return a.Name < b.Name
		}
		if c := pack.MustCompareSemVer(a.Version, b.Version); c != 0 {
			return c > 0
		}
		if a.Os != b.Os {
			return a.Os < b.Os
		}
		return a.Arch < b.Arch
	})

	res.Packages = len(entries)

	// 服务清单 + 签名。
	si := &pack.ServicesIndex{Schema: pack.SchemaVersion, GeneratedAt: now, Packages: entries}
	if err := trust.SignIndex(si, g.ContentPriv, g.ContentKeyID); err != nil {
		return res, fmt.Errorf("清单签名失败: %w", err)
	}
	if err := writeIndexJSON(filepath.Join(svcDir, "index.json"), si); err != nil {
		return res, err
	}

	// ── 产品域：扫描 → 引用完整性 → 真实清单（不写 placeholder）──
	prodDir := filepath.Join(g.CairnDir, "products")
	if err := os.MkdirAll(prodDir, 0o755); err != nil {
		return res, err
	}
	// 引用完整性对照本次扫描的实时服务集合（非旧清单快照）。
	svcSet := make(map[string]bool, len(entries))
	for _, e := range entries {
		svcSet[e.Name+"|"+e.Version] = true
	}
	// 旧产品清单的 releasedAt：沿用旧值，重扫幂等。
	oldProdReleased := map[string]time.Time{}
	if raw, err := os.ReadFile(filepath.Join(prodDir, "index.json")); err == nil {
		if pi, perr := pack.ParseProductsIndex(raw); perr == nil {
			for _, e := range pi.Products {
				oldProdReleased[e.Name+"|"+e.Version] = e.ReleasedAt
			}
		}
	}
	prodEntries := []pack.ProductEntry{} // 非 nil：序列化为 [] 而非 null
	err = filepath.WalkDir(prodDir, func(path string, d os.DirEntry, err error) error {
		if err != nil || d.IsDir() || !strings.HasSuffix(d.Name(), ".cairnproduct") {
			return nil
		}
		e, pm, perr := inspectProduct(path)
		if perr != nil {
			res.Skipped++
			return nil // 坏产品包跳过并计数，不阻断清单重建
		}
		for _, ref := range pm.Services {
			if !svcSet[ref.Name+"|"+ref.Version] {
				res.Skipped++ // 引用悬空：文件保留在树中，不纳入清单
				return nil
			}
		}
		if old, ok := oldProdReleased[e.Name+"|"+e.Version]; ok && !old.IsZero() {
			e.ReleasedAt = old
		}
		prodEntries = append(prodEntries, *e)
		return nil
	})
	if err != nil {
		return res, err
	}
	// 确定性排序：name ↑ → version ↓（semver）。
	sort.Slice(prodEntries, func(i, j int) bool {
		a, b := prodEntries[i], prodEntries[j]
		if a.Name != b.Name {
			return a.Name < b.Name
		}
		return pack.MustCompareSemVer(a.Version, b.Version) > 0
	})
	res.Products = len(prodEntries)

	pi := &pack.ProductsIndex{Schema: pack.SchemaVersion, GeneratedAt: now, Products: prodEntries}
	if err := trust.SignProductsIndex(pi, g.ContentPriv, g.ContentKeyID); err != nil {
		return res, fmt.Errorf("产品清单签名失败: %w", err)
	}
	if err := writeIndexJSON(filepath.Join(prodDir, "index.json"), pi); err != nil {
		return res, err
	}

	// 根索引（总入口）：products 域真实计数，无 placeholder。
	rootIdx := map[string]any{
		"schema":      pack.SchemaVersion,
		"generatedAt": now,
		"domains": map[string]any{
			"services": map[string]any{
				"index": "services/index.json", "count": len(entries), "updatedAt": now,
			},
			"products": map[string]any{
				"index": "products/index.json", "count": len(prodEntries), "updatedAt": now,
			},
		},
	}
	if err := writeIndexJSON(filepath.Join(g.CairnDir, "index.json"), rootIdx); err != nil {
		return res, err
	}
	return res, nil
}

// InspectPkg 读包首条目 manifest，生成清单条目（url 相对 services/index.json）。
func InspectPkg(path string) (*pack.IndexEntry, error) {
	zr, err := zip.OpenReader(path)
	if err != nil {
		return nil, err
	}
	defer zr.Close()
	if len(zr.File) == 0 || zr.File[0].Name != "manifest.json" {
		return nil, fmt.Errorf("manifest.json 不是首条目")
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
	m := new(pack.Manifest)
	if err := json.Unmarshal(data, m); err != nil {
		return nil, err
	}
	if err := m.Validate(); err != nil {
		return nil, err
	}
	st, err := os.Stat(path)
	if err != nil {
		return nil, err
	}
	sum, err := pack.Sha256File(path)
	if err != nil {
		return nil, err
	}
	return &pack.IndexEntry{
		Name: m.Name, Version: m.Version, Os: m.Os, Arch: m.Arch,
		// url 相对本清单（services/index.json）：包在 services/{name}/ 下。
		URL:                filepath.ToSlash(mustRel(filepath.Dir(filepath.Dir(path)), path)),
		Sha256:             sum,
		SizeBytes:          st.Size(),
		MinPlatformVersion: m.MinPlatformVersion,
		ReleasedAt:         time.Now().UTC(),
		Notes:              m.ReleaseNotes,
		// 市场展示元数据（设备端忽略）。
		DisplayName: m.DisplayName, Author: m.Author, Description: m.Description,
		Tags: m.Tags, Deps: m.Deps, ServiceType: m.ServiceType,
	}, nil
}

func mustRel(base, target string) string {
	rel, err := filepath.Rel(base, target)
	if err != nil {
		return filepath.Base(target)
	}
	return rel
}

// writeIndexJSON 原子写：.tmp + rename（避免设备读到写了一半的清单）。
func writeIndexJSON(path string, v any) error {
	raw, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, raw, 0o644); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}
