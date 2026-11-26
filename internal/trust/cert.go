package trust

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"time"
)

// AccessCert 旧的准入证书。管理页已不再签发，这里只留给既有登记代码编译。
type AccessCert struct {
	ID         string    `json:"id"`
	PlatformID string    `json:"platformId"`
	KeyID      string    `json:"keyId"`
	IssuedAt   time.Time `json:"issuedAt"`
	ExpiresAt  time.Time `json:"expiresAt"`
	Sig        string    `json:"sig"`
}

// IssueAccessCert 用身份密钥签一张准入证书。每次调用的 ID 都不同。
func IssueAccessCert(priv ed25519.PrivateKey, keyID, name string, issued, expires time.Time) (*AccessCert, error) {
	var buf [16]byte
	if _, err := rand.Read(buf[:]); err != nil {
		return nil, err
	}
	c := &AccessCert{
		ID: hex.EncodeToString(buf[:]), PlatformID: name, KeyID: keyID,
		IssuedAt: issued, ExpiresAt: expires,
	}
	msg, err := json.Marshal(struct {
		ID         string    `json:"id"`
		PlatformID string    `json:"platformId"`
		KeyID      string    `json:"keyId"`
		IssuedAt   time.Time `json:"issuedAt"`
		ExpiresAt  time.Time `json:"expiresAt"`
	}{c.ID, c.PlatformID, c.KeyID, c.IssuedAt, c.ExpiresAt})
	if err != nil {
		return nil, err
	}
	c.Sig = base64.StdEncoding.EncodeToString(ed25519.Sign(priv, msg))
	return c, nil
}

// Marshal 证书 JSON。
func (c *AccessCert) Marshal() ([]byte, error) {
	return json.Marshal(c)
}
