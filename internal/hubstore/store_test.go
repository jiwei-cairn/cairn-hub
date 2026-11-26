package hubstore

import (
	"errors"
	"path/filepath"
	"testing"
	"time"
)

func TestEnrollRevokeList(t *testing.T) {
	db, err := Open(filepath.Join(t.TempDir(), "hub.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = Close(db) }() // Windows：未关闭句柄会卡住 TempDir 清理
	now := time.Now()

	p := Platform{
		PlatformID: "site-01", PublicKey: "cHVi", Scopes: "publish-package,market",
		CertJSON: "{}", IssuedAt: now, ExpiresAt: now.Add(time.Hour),
	}
	if err := Enroll(db, p); err != nil {
		t.Fatal(err)
	}
	if IsRevoked(db, "site-01") {
		t.Fatal("新登记的平台不应处于吊销态")
	}

	// 再登记（upsert）：换钥替换原行，仍只有一行。
	p2 := p
	p2.PublicKey = "cHViMg=="
	if err := Enroll(db, p2); err != nil {
		t.Fatal(err)
	}
	got, err := Get(db, "site-01")
	if err != nil {
		t.Fatal(err)
	}
	if got.PublicKey != "cHViMg==" {
		t.Fatalf("再登记应替换公钥，实际 %q", got.PublicKey)
	}
	list, _ := List(db)
	if len(list) != 1 {
		t.Fatalf("再登记后应仍只有一行，实际 %d", len(list))
	}

	// 吊销与重复吊销。
	ok, err := Revoke(db, "site-01")
	if err != nil || !ok {
		t.Fatalf("吊销应成功: %v", err)
	}
	if !IsRevoked(db, "site-01") {
		t.Fatal("吊销后应处于吊销态")
	}
	if ok, _ := Revoke(db, "site-01"); ok {
		t.Fatal("重复吊销应返回不存在有效态")
	}

	// 吊销后再登记 → 清除吊销态（换钥恢复路径）。
	if err := Enroll(db, p); err != nil {
		t.Fatal(err)
	}
	if IsRevoked(db, "site-01") {
		t.Fatal("再登记应清除吊销态")
	}

	p.CertID = "cert-1"
	if err := Enroll(db, p); err != nil {
		t.Fatal(err)
	}
	if err := CertCurrent(db, "site-01", "cert-1"); err != nil {
		t.Fatal(err)
	}
	if err := CertCurrent(db, "site-01", "cert-old"); !errors.Is(err, ErrCertReplaced) {
		t.Fatalf("旧证书应失效，实际 %v", err)
	}

	// 不存在的平台。
	if _, err := Get(db, "nope"); err == nil {
		t.Fatal("查询不存在的平台应报错")
	}
	if IsRevoked(db, "nope") {
		t.Fatal("不存在的平台不应视为吊销")
	}
}
