// Package enroll 签发准入证书并写入注册表。管理页走这一条路径。
package enroll

import (
	"crypto/ed25519"
	"errors"
	"regexp"
	"strings"
	"time"

	"github.com/jiwei-cairn/cairn-hub/internal/hubstore"
	"github.com/jiwei-cairn/cairn-hub/internal/trust"
	"gorm.io/gorm"
)

// Scopes 准入证书的固定能力：发布服务包、发布产品、市场下载。
const Scopes = "publish-package,publish-suite,market"

// 平台名：字母或数字开头，其余为字母、数字、点、下划线、短横线，最长 64。
var namePattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`)

var (
	ErrBadName = errors.New("平台名只能包含字母、数字、点、下划线和短横线，且以字母或数字开头")
	ErrBadDays = errors.New("有效天数需在 1–3650")
)

// Issued 一次签发的结果。Raw 是交给平台导入的证书 JSON。
type Issued struct {
	Cert *trust.AccessCert
	Raw  []byte
}

// Issue 用身份根密钥签发证书，并按平台名登记。同一名字再次签发会替换 CertID，旧文件立即失效。
func Issue(db *gorm.DB, priv ed25519.PrivateKey, keyID, name string, days int, now time.Time) (*Issued, error) {
	name = strings.TrimSpace(name)
	if !namePattern.MatchString(name) {
		return nil, ErrBadName
	}
	if days < 1 || days > 3650 {
		return nil, ErrBadDays
	}
	cert, err := trust.IssueAccessCert(priv, keyID, name, now, now.Add(time.Duration(days)*24*time.Hour))
	if err != nil {
		return nil, err
	}
	raw, err := cert.Marshal()
	if err != nil {
		return nil, err
	}
	if err := hubstore.Enroll(db, hubstore.Platform{
		PlatformID: name,
		CertID:     cert.ID,
		Scopes:     Scopes,
		CertJSON:   string(raw),
		IssuedAt:   now,
		ExpiresAt:  cert.ExpiresAt,
	}); err != nil {
		return nil, err
	}
	return &Issued{Cert: cert, Raw: raw}, nil
}
