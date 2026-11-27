package ingest

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/jiwei-cairn/cairn-hub/internal/pack"
)

// ResignResult 重签结果。
type ResignResult struct {
	Resigned int `json:"resigned"` // 用当前密钥重签的服务包数
	Skipped  int `json:"skipped"`  // 跳过的不合规包（与重扫同口径）
}

// ResignAll 用当前内容密钥重签全部服务包并重建清单。密钥轮换后使用：
// 存量包的旧签名被整体替换为新密钥签名，releasedAt 由重扫沿用不漂移。
// 坏包跳过并计数，不阻断其余包重签。
func (g *Ingester) ResignAll() (ResignResult, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	res := ResignResult{}
	svcDir := filepath.Join(g.CairnDir, "services")
	err := filepath.WalkDir(svcDir, func(path string, d os.DirEntry, err error) error {
		if err != nil || d.IsDir() || !strings.HasSuffix(d.Name(), ".cairnpkg") {
			return nil
		}
		p, oerr := pack.Open(path)
		if oerr != nil {
			res.Skipped++
			return nil
		}
		m := p.Manifest
		if cerr := p.Close(); cerr != nil {
			return cerr
		}
		signed, rerr := g.rebuildSigned(path, m)
		if rerr != nil {
			return fmt.Errorf("重签 %s 失败: %w", d.Name(), rerr)
		}
		if merr := moveFile(signed, path); merr != nil {
			_ = os.Remove(signed)
			return fmt.Errorf("重签落位 %s 失败: %w", d.Name(), merr)
		}
		res.Resigned++
		return nil
	})
	if err != nil {
		return res, err
	}
	if _, err := g.reindex(); err != nil {
		return res, fmt.Errorf("重签完成但清单重建失败（可经 /rescan 修复）: %w", err)
	}
	return res, nil
}
