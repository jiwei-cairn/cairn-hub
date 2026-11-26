// Package admintoken 管理页口令。与平台准入证书分开：持有证书的平台不能打开管理页。
package admintoken

import (
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

const fileName = "admin.token"

// Ensure 返回管理口令。explicit 非空时直接使用且不写盘；
// 否则读取 {dir}/admin.token，不存在则生成并写入（0600）。
// created 为 true 表示本次新生成。
func Ensure(dir, explicit string) (token string, created bool, err error) {
	if token = strings.TrimSpace(explicit); token != "" {
		return token, false, nil
	}
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return "", false, err
	}
	path := filepath.Join(dir, fileName)
	if raw, err := os.ReadFile(path); err == nil {
		token = strings.TrimSpace(string(raw))
		if token == "" {
			return "", false, fmt.Errorf("%s 是空的", path)
		}
		return token, false, nil
	} else if !os.IsNotExist(err) {
		return "", false, err
	}
	var buf [24]byte
	if _, err := rand.Read(buf[:]); err != nil {
		return "", false, err
	}
	token = hex.EncodeToString(buf[:])
	if err := os.WriteFile(path, []byte(token+"\n"), 0o600); err != nil {
		return "", false, err
	}
	return token, true, nil
}

// Path 口令文件路径（仅在未通过 -admin-token 指定时使用）。
func Path(dir string) string { return filepath.Join(dir, fileName) }
