// Package keys — 服务端密钥管理：身份根密钥（签发平台证书）与内容签名密钥
// （签 manifest 与清单索引）。两把钥匙职责不同、轮换节奏不同，必须分离（§12）。
//
// 密钥落数据目录（{data}/identity.key、content.key，0600），首次启动自动生成；
// 私钥绝不入 git、绝不经网络发送。内容公钥 + keyId 需编译进设备侧信任列表
// （cairn-platform internal/api/trustlist.go）。
package keys

import (
	"crypto/ed25519"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/jiwei-cairn/cairn-hub/internal/trust"
)

// Store 服务端密钥组。
type Store struct {
	Dir           string
	IdentityPriv  ed25519.PrivateKey
	IdentityPub   ed25519.PublicKey
	IdentityKeyID string
	ContentPriv   ed25519.PrivateKey
	ContentPub    ed25519.PublicKey
	ContentKeyID  string
}

// Ensure 加载（或首次生成）全部密钥。幂等。
func Ensure(dir string) (*Store, error) {
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return nil, err
	}
	s := &Store{Dir: dir}
	var err error
	if s.IdentityPriv, s.IdentityPub, s.IdentityKeyID, err = ensureKey(dir, "identity"); err != nil {
		return nil, fmt.Errorf("身份根密钥: %w", err)
	}
	if s.ContentPriv, s.ContentPub, s.ContentKeyID, err = ensureKey(dir, "content"); err != nil {
		return nil, fmt.Errorf("内容签名密钥: %w", err)
	}
	return s, nil
}

// ensureKey 单把钥匙：存在则加载（key + keyid），不存在则生成并落盘
// （priv 0600；keyid / pub 明文，供登记与编译进信任列表）。
func ensureKey(dir, name string) (ed25519.PrivateKey, ed25519.PublicKey, string, error) {
	privPath := filepath.Join(dir, name+".key")
	idPath := filepath.Join(dir, name+".keyid")
	pubPath := filepath.Join(dir, name+".pub")

	if raw, err := os.ReadFile(privPath); err == nil {
		priv, err := trust.DecodePrivateKey(strings.TrimSpace(string(raw)))
		if err != nil {
			return nil, nil, "", fmt.Errorf("读取 %s 失败: %w", privPath, err)
		}
		idRaw, err := os.ReadFile(idPath)
		if err != nil {
			return nil, nil, "", fmt.Errorf("读取 %s 失败: %w", idPath, err)
		}
		keyID := strings.TrimSpace(string(idRaw))
		if keyID == "" {
			return nil, nil, "", fmt.Errorf("%s 是空的", idPath)
		}
		return priv, priv.Public().(ed25519.PublicKey), keyID, nil
	} else if !os.IsNotExist(err) {
		return nil, nil, "", err
	}

	pub, priv, err := trust.GenerateKey()
	if err != nil {
		return nil, nil, "", err
	}
	keyID := name + "-" + trust.KeyFingerprint(pub)
	if err := os.WriteFile(privPath, []byte(trust.EncodePrivateKey(priv)), 0o600); err != nil {
		return nil, nil, "", err
	}
	if err := os.WriteFile(idPath, []byte(keyID), 0o644); err != nil {
		return nil, nil, "", err
	}
	if err := os.WriteFile(pubPath, []byte(trust.EncodePublicKey(pub)), 0o644); err != nil {
		return nil, nil, "", err
	}
	return priv, pub, keyID, nil
}
