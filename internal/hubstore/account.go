package hubstore

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"regexp"
	"strings"
	"time"

	"gorm.io/gorm"
)

// Account 业务账户。只能调用升级和发布，不能登录管理页。
type Account struct {
	ID           uint   `gorm:"primaryKey"`
	Username     string `gorm:"uniqueIndex;not null"`
	PasswordHash string `gorm:"not null"`
	Disabled     bool
	CreatedAt    time.Time
	UpdatedAt    time.Time
}

// 用户名：字母或数字开头，其余为字母、数字、点、下划线、短横线，最长 64。
// admin 留给管理页登录，不能当作业务账户。
var accountNamePattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`)

var (
	ErrBadUsername      = errors.New("用户名只能包含字母、数字、点、下划线和短横线，且以字母或数字开头")
	ErrReservedUsername = errors.New("admin 是管理页账户，不能当作业务账户")
	ErrAccountExists    = errors.New("用户名已存在")
	ErrAccountNotFound  = errors.New("没有这个业务账户")
	ErrAccountUnknown   = errors.New("用户名或口令错误")
	ErrAccountDisabled  = errors.New("账户已停用")
)

const passwordIters = 20000

// dummySalt 让「用户不存在」也做一次同样的口令拉伸。
var dummySalt = []byte("cairn-hub-dummy!")

// CreateAccount 新建业务账户。口令由服务端生成，只在返回值里出现一次。
func CreateAccount(db *gorm.DB, username string) (plain string, err error) {
	username, err = normalizeUsername(username)
	if err != nil {
		return "", err
	}
	var n int64
	if err := db.Model(&Account{}).Where("username = ?", username).Count(&n).Error; err != nil {
		return "", err
	}
	if n > 0 {
		return "", ErrAccountExists
	}
	plain, err = newPassword()
	if err != nil {
		return "", err
	}
	hash, err := hashPassword(plain)
	if err != nil {
		return "", err
	}
	acc := Account{Username: username, PasswordHash: hash}
	if err := db.Create(&acc).Error; err != nil {
		return "", err
	}
	return plain, nil
}

// ResetAccountPassword 更换口令。新口令只在返回值里出现一次。
func ResetAccountPassword(db *gorm.DB, username string) (plain string, err error) {
	acc, err := findAccount(db, username)
	if err != nil {
		return "", err
	}
	plain, err = newPassword()
	if err != nil {
		return "", err
	}
	hash, err := hashPassword(plain)
	if err != nil {
		return "", err
	}
	if err := db.Model(acc).Update("password_hash", hash).Error; err != nil {
		return "", err
	}
	return plain, nil
}

// SetAccountDisabled 停用或重新启用。
func SetAccountDisabled(db *gorm.DB, username string, disabled bool) error {
	acc, err := findAccount(db, username)
	if err != nil {
		return err
	}
	return db.Model(acc).Update("disabled", disabled).Error
}

// DeleteAccount 删除业务账户。
func DeleteAccount(db *gorm.DB, username string) error {
	acc, err := findAccount(db, username)
	if err != nil {
		return err
	}
	return db.Delete(acc).Error
}

// ListAccounts 按用户名列出业务账户。不含口令。
func ListAccounts(db *gorm.DB) ([]Account, error) {
	var list []Account
	err := db.Order("username asc").Find(&list).Error
	return list, err
}

// Authenticate 校验业务账户。口令错误和用户不存在返回同一个错误。
func Authenticate(db *gorm.DB, username, password string) error {
	username = strings.TrimSpace(username)
	var acc Account
	err := db.Where("username = ?", username).First(&acc).Error
	if errors.Is(err, gorm.ErrRecordNotFound) {
		_ = stretchPassword(dummySalt, password)
		return ErrAccountUnknown
	}
	if err != nil {
		return err
	}
	if !passwordMatches(acc.PasswordHash, password) {
		return ErrAccountUnknown
	}
	if acc.Disabled {
		return ErrAccountDisabled
	}
	return nil
}

func findAccount(db *gorm.DB, username string) (*Account, error) {
	username, err := normalizeUsername(username)
	if err != nil {
		return nil, err
	}
	var acc Account
	if err := db.Where("username = ?", username).First(&acc).Error; err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return nil, ErrAccountNotFound
		}
		return nil, err
	}
	return &acc, nil
}

func normalizeUsername(username string) (string, error) {
	username = strings.TrimSpace(username)
	if strings.EqualFold(username, "admin") {
		return "", ErrReservedUsername
	}
	if !accountNamePattern.MatchString(username) {
		return "", ErrBadUsername
	}
	return username, nil
}

func newPassword() (string, error) {
	var buf [18]byte
	if _, err := rand.Read(buf[:]); err != nil {
		return "", err
	}
	return hex.EncodeToString(buf[:]), nil
}

func hashPassword(password string) (string, error) {
	var salt [16]byte
	if _, err := rand.Read(salt[:]); err != nil {
		return "", err
	}
	sum := stretchPassword(salt[:], password)
	return hex.EncodeToString(salt[:]) + "$" + hex.EncodeToString(sum), nil
}

func passwordMatches(stored, password string) bool {
	saltHex, sumHex, ok := strings.Cut(stored, "$")
	if !ok {
		return false
	}
	salt, err1 := hex.DecodeString(saltHex)
	want, err2 := hex.DecodeString(sumHex)
	if err1 != nil || err2 != nil || len(salt) == 0 || len(want) == 0 {
		return false
	}
	got := stretchPassword(salt, password)
	return subtle.ConstantTimeCompare(got, want) == 1
}

func stretchPassword(salt []byte, password string) []byte {
	mac := hmac.New(sha256.New, salt)
	_, _ = mac.Write([]byte(password))
	sum := mac.Sum(nil)
	block := []byte(password)
	for i := 0; i < passwordIters; i++ {
		mac.Reset()
		_, _ = mac.Write(sum)
		_, _ = mac.Write(block)
		sum = mac.Sum(nil)
	}
	return sum
}
