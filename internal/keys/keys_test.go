package keys

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/jiwei-cairn/cairn-hub/internal/trust"
)

func TestEnsureRejectsKeyWithoutID(t *testing.T) {
	dir := t.TempDir()
	_, priv, err := trust.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "identity.key"), []byte(trust.EncodePrivateKey(priv)), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Ensure(dir); err == nil {
		t.Fatal("私钥在而 keyid 缺失时应失败，不能带着空 keyId 继续")
	}
}
