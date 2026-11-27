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
	"sync"
	"time"

	"github.com/jiwei-cairn/cairn-hub/internal/pack"
	"github.com/jiwei-cairn/cairn-hub/internal/trust"
)

// ErrConflict 同四元组已存在且内容不同。
var ErrConflict = errors.New("版本冲突：同四元组已存在且内容不同")

// ErrBrokenRefs 产品套件引用的服务版本未在服务器发布。
var ErrBrokenRefs = errors.New("套件引用未发布的服务版本")

// Result 发布结果。
type Result struct {
	Name       string `json:"name"`
	Version    string `json:"version"`
	Canonical  string `json:"canonical"` // 相对 cairn/ 的规范路径
	Sha256     string `json:"sha256"`    // 落位文件整包哈希（服务包经内容签名，可能与上传包不同）
	SizeBytes  int64  `json:"sizeBytes"`
	Idempotent bool   `json:"idempotent"` // 同四元组同内容重复上传，未重写
}

// ReindexResult 重扫结果。
type ReindexResult struct {
	Packages int `json:"packages"` // 纳入服务清单的包数
	Products int `json:"products"` // 纳入产品清单的套件数
	Skipped  int `json:"skipped"`  // 跳过的不合规条目（服务包 + 产品包合计）
}

// Ingester 发布器。写操作（发布/重扫/重签）经 mu 串行化：
// 它们共享目录树与清单的固定名临时文件，并发执行会互相覆盖。
type Ingester struct {
	CairnDir     string // 静态根下的 cairn/ 目录
	ContentPriv  ed25519.PrivateKey
	ContentKeyID string

	mu sync.Mutex
}

// Publish 处理一个已落在本地的上传包文件。
func (g *Ingester) Publish(pkgPath string) (*Result, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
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
	if _, err := g.reindex(); err != nil {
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

// moveFile rename 优先，跨盘（Windows 的 C:→E: 等）回退为 copy+delete
// （自 devserver 迁入）。源删除失败不视为失败：目标已完整写入。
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
