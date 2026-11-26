// Package hubstore — 平台身份注册表（enrollment 登记、吊销、查询）。
//
// 服务器侧信任锚：证书验签通过后仍需查本表判定吊销（即刻生效）；
// 再登记（upsert）自动清除吊销态，用于平台换钥。
package hubstore

import (
	"errors"
	"os"
	"path/filepath"
	"time"

	"github.com/glebarez/sqlite"
	"gorm.io/gorm"
	"gorm.io/gorm/logger"
)

// Platform 注册表行。一张准入证书对应一行；再签发替换 CertID，旧文件立即失效。
type Platform struct {
	ID         uint   `gorm:"primaryKey"`
	PlatformID string `gorm:"uniqueIndex;not null"`
	CertID     string // 当前有效证书 id
	PublicKey  string // 历史字段，准入证书不再使用平台公钥
	Scopes     string // 固定为发布软件、发布产品、市场下载
	CertJSON   string // 签发的证书全文（审计）
	IssuedAt   time.Time
	ExpiresAt  time.Time
	Revoked    bool
	RevokedAt  *time.Time
	CreatedAt  time.Time `json:"-"`
	UpdatedAt  time.Time `json:"-"`
}

// 证书登记状态。
var (
	ErrCertUnknown  = errors.New("证书未在本枢纽登记")
	ErrCertRevoked  = errors.New("证书已吊销")
	ErrCertReplaced = errors.New("证书已更换，请重新导入")
)

// Open 打开（或创建）注册库。管理 CLI 与服务端共库：
// WAL 允许服务端持续读、管理 CLI 并发写，吊销即刻生效。
func Open(path string) (*gorm.DB, error) {
	if dir := filepath.Dir(path); dir != "" && dir != "." {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			return nil, err
		}
	}
	dsn := path + "?_pragma=busy_timeout(5000)&_pragma=journal_mode(WAL)&_pragma=synchronous(NORMAL)"
	db, err := gorm.Open(sqlite.Open(dsn), &gorm.Config{Logger: logger.Discard})
	if err != nil {
		return nil, err
	}
	if err := db.AutoMigrate(&Platform{}, &Account{}); err != nil {
		return nil, err
	}
	return db, nil
}

// Enroll 登记（或再登记）平台：按 platformId upsert，再登记清除吊销态。
func Enroll(db *gorm.DB, p Platform) error {
	var exist Platform
	err := db.Where("platform_id = ?", p.PlatformID).First(&exist).Error
	if err == nil {
		p.ID = exist.ID
		p.CreatedAt = exist.CreatedAt
		return db.Save(&p).Error
	}
	if !errors.Is(err, gorm.ErrRecordNotFound) {
		return err
	}
	return db.Create(&p).Error
}

// Revoke 吊销（返回是否存在有效态条目）。
func Revoke(db *gorm.DB, platformID string) (bool, error) {
	res := db.Model(&Platform{}).
		Where("platform_id = ? AND revoked = ?", platformID, false).
		Updates(map[string]any{"revoked": true, "revoked_at": time.Now()})
	return res.RowsAffected > 0, res.Error
}

// Get 查询单个平台。
func Get(db *gorm.DB, platformID string) (*Platform, error) {
	var p Platform
	if err := db.Where("platform_id = ?", platformID).First(&p).Error; err != nil {
		return nil, err
	}
	return &p, nil
}

// List 全部平台（按 platformId 排序）。
func List(db *gorm.DB) ([]Platform, error) {
	var list []Platform
	err := db.Order("platform_id asc").Find(&list).Error
	return list, err
}

// CertCurrent 证书是否为该平台当前有效的一张（未吊销且 id 匹配）。
func CertCurrent(db *gorm.DB, platformID, certID string) error {
	p, err := Get(db, platformID)
	if errors.Is(err, gorm.ErrRecordNotFound) {
		return ErrCertUnknown
	}
	if err != nil {
		return err
	}
	if p.Revoked {
		return ErrCertRevoked
	}
	if p.CertID != certID {
		return ErrCertReplaced
	}
	return nil
}

// IsRevoked 吊销态查询（不存在视为未吊销——证书验签会另行拦截）。
func IsRevoked(db *gorm.DB, platformID string) bool {
	var p Platform
	if err := db.Select("revoked").Where("platform_id = ?", platformID).First(&p).Error; err != nil {
		return false
	}
	return p.Revoked
}

// Close 关闭底层数据库连接（测试清理时调用；服务端进程随退出关闭）。
func Close(db *gorm.DB) error {
	if db == nil {
		return nil
	}
	sqlDB, err := db.DB()
	if err != nil {
		return err
	}
	return sqlDB.Close()
}
