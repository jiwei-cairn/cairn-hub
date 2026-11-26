package trust

import (
	"crypto/ed25519"

	"github.com/jiwei-cairn/cairn-hub/internal/pack"
)

// SignManifest 签名服务包清单。
func SignManifest(m *pack.Manifest, priv ed25519.PrivateKey, keyID string) error {
	raw, err := signJSON(m, priv, keyID)
	if err != nil {
		return err
	}
	m.Signature = raw
	return nil
}

// VerifyManifest 用信任列表验证服务包清单。至少一条签名命中即可。
func VerifyManifest(m *pack.Manifest, ring KeyRing) error {
	return verifyJSON(m, m.Signature, ring)
}

// SignIndex 签名服务清单。
func SignIndex(si *pack.ServicesIndex, priv ed25519.PrivateKey, keyID string) error {
	raw, err := signJSON(si, priv, keyID)
	if err != nil {
		return err
	}
	si.Signature = raw
	return nil
}

// VerifyIndex 验证服务清单签名。
func VerifyIndex(si *pack.ServicesIndex, ring KeyRing) error {
	return verifyJSON(si, si.Signature, ring)
}

// SignProductsIndex 签名产品清单。
func SignProductsIndex(pi *pack.ProductsIndex, priv ed25519.PrivateKey, keyID string) error {
	raw, err := signJSON(pi, priv, keyID)
	if err != nil {
		return err
	}
	pi.Signature = raw
	return nil
}

// VerifyProductsIndex 验证产品清单签名。
func VerifyProductsIndex(pi *pack.ProductsIndex, ring KeyRing) error {
	return verifyJSON(pi, pi.Signature, ring)
}
