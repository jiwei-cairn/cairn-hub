// Package ingest — 发布流水线：验包 → 冲突判定 → 内容签名 → 落位 → 重扫。
//
// 服务器侧核心（自 devserver rescan/inspectPkg 演化）：
//
//	冲突规则   同四元组（name/version/os/arch）已存在且 files[] 一致 → 幂等成功；
//	           不一致 → 拒绝（同版本重发必须先在服务器删除旧文件或提升版本号）
//	内容签名   发布时用内容密钥重签 manifest 并重建 zip（manifest 仍为首条目），
//	           整包哈希以落位文件为准（与上传包不同是预期行为）
//	重扫       全量重建三份 index.json：releasedAt 沿用旧值（历史不因重扫漂移）、
//	           确定性排序（name↑ → version↓ → os → arch）、清单签名；
//	           不合规包跳过并计数（目录树由本服务管理，好包不因坏包连坐）
package ingest

import (
	"archive/zip"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/jiwei-cairn/cairn-pkg/pack"
	"github.com/jiwei-cairn/cairn-pkg/trust"
)

// ErrConflict 同四元组已存在且内容不同。
var ErrConflict = errors.New("版本冲突：同四元组已存在且内容不同")

// Result 发布结果。
type Result struct {
	Name       string `json:"name"`
	Version    string `json:"version"`
	Canonical  string `json:"canonical"` // 相对 cairn/ 的规范路径
	Sha256     string `json:"sha256"`    // 落位文件整包哈希（经内容签名，可能与上传包不同）
	SizeBytes  int64  `json:"sizeBytes"`
	Idempotent bool   `json:"idempotent"` // 同四元组同内容重复上传，未重写
}

// ReindexResult 重扫结果。
type ReindexResult struct {
	Packages int `json:"packages"` // 纳入清单的包数
	Skipped  int `json:"skipped"`  // 跳过的不合规包数
}

// Ingester 发布器。
type Ingester struct {
	CairnDir     string // 静态根下的 cairn/ 目录
	ContentPriv  ed25519.PrivateKey
	ContentKeyID string
}

// Publish 处理一个已落在本地的上传包文件。
func (g *Ingester) Publish(pkgPath string) (*Result, error) {
	p, err := pack.Open(pkgPath)
	if err != nil {
		return nil, fmt.Errorf("包校验失败: %w", err)
	}
	m := p.Manifest
	if err := p.Close(); err != nil {
		return nil, err
	}

	canonical := fmt.Sprintf("%s-%s-%s-%s.cairnpkg", m.Name, m.Version, m.Os, m.Arch)
	dstDir := filepath.Join(g.CairnDir, "services", m.Name)
	dst := filepath.Join(dstDir, canonical)

	// 冲突判定：同四元组已存在 → files[] 一致 = 幂等；不一致 = 冲突。
	if existing, err := pack.Open(dst); err == nil {
		same := filesMatch(existing.Manifest, m)
		_ = existing.Close()
		if same {
			return g.resultFor(dst, m, canonical, true)
		}
		return nil, fmt.Errorf(
			"%w：%s 已存在；如需重发请先在服务器删除该文件或提升版本号", ErrConflict, canonical)
	}

	// 内容签名 + 重建 zip → 落位。
	signed, err := g.rebuildSigned(pkgPath, m)
	if err != nil {
		return nil, err
	}
	if err := os.MkdirAll(dstDir, 0o755); err != nil {
		_ = os.Remove(signed)
		return nil, err
	}
	if err := moveFile(signed, dst); err != nil {
		_ = os.Remove(signed)
		return nil, err
	}
	if _, err := g.Reindex(); err != nil {
		return nil, fmt.Errorf("落位成功但清单重建失败（可经 /rescan 修复）: %w", err)
	}
	return g.resultFor(dst, m, canonical, false)
}

// resultFor 从落位文件计算结果。
func (g *Ingester) resultFor(path string, m *pack.Manifest, canonical string, idem bool) (*Result, error) {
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
		Canonical: "services/" + m.Name + "/" + canonical,
		Sha256:    sum, SizeBytes: st.Size(), Idempotent: idem,
	}, nil
}

// filesMatch 两份清单的 files[] 是否逐项一致（路径+哈希+大小，顺序敏感）。
// 不比较 signature：内容相同即视为同一发布（重签不构成新版本）。
func filesMatch(a, b *pack.Manifest) bool {
	if len(a.Files) != len(b.Files) {
		return false
	}
	for i := range a.Files {
		x, y := a.Files[i], b.Files[i]
		if x.Path != y.Path || x.Sha256 != y.Sha256 || x.SizeBytes != y.SizeBytes {
			return false
		}
	}
	return true
}

// rebuildSigned 用内容密钥重签 manifest 并重建 zip（签名后的 manifest 为首条目）。
func (g *Ingester) rebuildSigned(srcPath string, m *pack.Manifest) (string, error) {
	if err := trust.SignManifest(m, g.ContentPriv, g.ContentKeyID); err != nil {
		return "", err
	}
	manifestRaw, err := json.Marshal(m)
	if err != nil {
		return "", err
	}
	zr, err := zip.OpenReader(srcPath)
	if err != nil {
		return "", err
	}
	defer zr.Close()

	out := srcPath + ".signed"
	fw, err := os.Create(out)
	if err != nil {
		return "", err
	}
	closed := false
	defer func() {
		if !closed {
			_ = fw.Close()
			_ = os.Remove(out)
		}
	}()
	zw := zip.NewWriter(fw)

	// Z1：manifest.json（已签名）必须是第一个条目。
	mh := &zip.FileHeader{Name: "manifest.json", Method: zip.Deflate}
	mh.SetMode(0o644)
	mw, err := zw.CreateHeader(mh)
	if err != nil {
		return "", err
	}
	if _, err := mw.Write(manifestRaw); err != nil {
		return "", err
	}
	for _, zf := range zr.File {
		if zf.Name == "manifest.json" {
			continue
		}
		hdr := zf.FileHeader // 拷贝：名称/压缩方式/权限原样保留
		w, err := zw.CreateHeader(&hdr)
		if err != nil {
			return "", err
		}
		rc, err := zf.Open()
		if err != nil {
			return "", err
		}
		if _, err := io.Copy(w, rc); err != nil {
			_ = rc.Close()
			return "", err
		}
		_ = rc.Close()
	}
	if err := zw.Close(); err != nil {
		return "", err
	}
	if err := fw.Close(); err != nil {
		return "", err
	}
	closed = true
	return out, nil
}

// Reindex 全量重扫：重建三份 index.json。
func (g *Ingester) Reindex() (ReindexResult, error) {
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

	// 根索引（总入口）。
	rootIdx := map[string]any{
		"schema":      pack.SchemaVersion,
		"generatedAt": now,
		"domains": map[string]any{
			"services": map[string]any{
				"index": "services/index.json", "count": len(entries), "updatedAt": now,
			},
			"products": map[string]any{
				"index": "products/index.json", "count": 0,
				"updatedAt": now, "placeholder": true,
			},
		},
	}
	if err := writeIndexJSON(filepath.Join(g.CairnDir, "index.json"), rootIdx); err != nil {
		return res, err
	}

	// products 占位（H1：不存在时创建）。
	prodDir := filepath.Join(g.CairnDir, "products")
	prodIdx := filepath.Join(prodDir, "index.json")
	if _, err := os.Stat(prodIdx); os.IsNotExist(err) {
		if err := os.MkdirAll(prodDir, 0o755); err != nil {
			return res, err
		}
		placeholder := map[string]any{
			"schema": pack.SchemaVersion, "generatedAt": now, "placeholder": true,
			"note": "产品 / 组态域尚未实现，实现留待编排功能落地", "products": []any{},
		}
		if err := writeIndexJSON(prodIdx, placeholder); err != nil {
			return res, err
		}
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

// moveFile rename 优先，跨盘（Windows 的 C:→E: 等）回退为 copy+delete
//（自 devserver 迁入）。源删除失败不视为失败：目标已完整写入。
func moveFile(src, dst string) error {
	if err := os.Rename(src, dst); err == nil {
		return nil
	}
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	out, err := os.Create(dst)
	if err != nil {
		return err
	}
	if _, err := io.Copy(out, in); err != nil {
		out.Close()
		_ = os.Remove(dst)
		return err
	}
	if err := out.Close(); err != nil {
		_ = os.Remove(dst)
		return err
	}
	for i := 0; i < 5; i++ {
		if err := os.Remove(src); err == nil {
			return nil
		}
		time.Sleep(100 * time.Millisecond)
	}
	return nil // 源删除尽力而为
}
