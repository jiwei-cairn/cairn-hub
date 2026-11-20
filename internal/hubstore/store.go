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

// Platform 注册表行。
type Platform struct {
	ID         uint      `gorm:"primaryKey"`
	PlatformID string    `gorm:"uniqueIndex;not null"`
	PublicKey  string    // base64(ed25519)
	Scopes     string    // 逗号分隔（publish-package|publish-suite|market）
	CertJSON   string    // 签发的证书全文（审计与再签发依据）
	IssuedAt   time.Time
	ExpiresAt  time.Time
	Revoked    bool
	RevokedAt  *time.Time
	CreatedAt  time.Time `json:"-"`
	UpdatedAt  time.Time `json:"-"`
}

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
	if err := db.AutoMigrate(&Platform{}); err != nil {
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
