// Package admintoken 管理页口令。每次启动更换。业务账户不能打开管理页。
package admintoken

import (
	"crypto/rand"
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
)

const fileName = "admin.token"

// Ensure 返回管理口令。explicit 非空时直接使用且不写盘。
// 否则每次调用都生成新口令，覆盖写入 {dir}/admin.token（0600）。
// created 为 true 表示本次新生成。
func Ensure(dir, explicit string) (token string, created bool, err error) {
	if token = strings.TrimSpace(explicit); token != "" {
		return token, false, nil
	}
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return "", false, err
	}
	var buf [24]byte
	if _, err := rand.Read(buf[:]); err != nil {
		return "", false, err
	}
	token = hex.EncodeToString(buf[:])
	path := filepath.Join(dir, fileName)
	if err := os.WriteFile(path, []byte(token+"\n"), 0o600); err != nil {
		return "", false, err
	}
	return token, true, nil
}

// Path 口令文件路径。hub.yaml 的 adminToken 非空时不写这个文件。
func Path(dir string) string { return filepath.Join(dir, fileName) }
