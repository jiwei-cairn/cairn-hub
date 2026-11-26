package admintoken

import (
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

func TestEnsureCreatesAndReloads(t *testing.T) {
	dir := t.TempDir()
	token, created, err := Ensure(dir, "")
	if err != nil {
		t.Fatal(err)
	}
	if !created || len(token) < 16 {
		t.Fatalf("应新建口令，created=%v len=%d", created, len(token))
	}
	st, err := os.Stat(filepath.Join(dir, "admin.token"))
	if err != nil {
		t.Fatal(err)
	}
	if runtime.GOOS != "windows" && st.Mode().Perm()&0o077 != 0 {
		t.Fatalf("口令文件应只有所有者可读，实际 %o", st.Mode().Perm())
	}
	again, created, err := Ensure(dir, "")
	if err != nil {
		t.Fatal(err)
	}
	if !created || again == "" || again == token {
		t.Fatal("再次启动应更换口令")
	}
	forced, created, err := Ensure(dir, "from-flag")
	if err != nil {
		t.Fatal(err)
	}
	if created || forced != "from-flag" {
		t.Fatalf("显式口令应原样使用，实际 %q created=%v", forced, created)
	}
}
