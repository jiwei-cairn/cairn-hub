package hubstore

import (
	"errors"
	"path/filepath"
	"testing"
)

func TestAccountLifecycle(t *testing.T) {
	db, err := Open(filepath.Join(t.TempDir(), "hub.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = Close(db) }()

	if _, err := CreateAccount(db, "admin"); !errors.Is(err, ErrReservedUsername) {
		t.Fatalf("admin 应被拒绝，实际 %v", err)
	}
	if _, err := CreateAccount(db, "bad name"); !errors.Is(err, ErrBadUsername) {
		t.Fatalf("非法用户名应被拒绝，实际 %v", err)
	}

	plain, err := CreateAccount(db, "site-01")
	if err != nil || len(plain) < 16 {
		t.Fatalf("创建失败: %v plain=%q", err, plain)
	}
	if _, err := CreateAccount(db, "site-01"); !errors.Is(err, ErrAccountExists) {
		t.Fatalf("重复创建应失败，实际 %v", err)
	}
	if err := Authenticate(db, "site-01", plain); err != nil {
		t.Fatal(err)
	}
	if err := Authenticate(db, "site-01", "wrong"); !errors.Is(err, ErrAccountUnknown) {
		t.Fatalf("错误口令应拒绝，实际 %v", err)
	}
	if err := Authenticate(db, "missing", plain); !errors.Is(err, ErrAccountUnknown) {
		t.Fatalf("未知用户应拒绝，实际 %v", err)
	}

	if err := SetAccountDisabled(db, "site-01", true); err != nil {
		t.Fatal(err)
	}
	if err := Authenticate(db, "site-01", plain); !errors.Is(err, ErrAccountDisabled) {
		t.Fatalf("停用后应拒绝，实际 %v", err)
	}
	if err := SetAccountDisabled(db, "site-01", false); err != nil {
		t.Fatal(err)
	}

	next, err := ResetAccountPassword(db, "site-01")
	if err != nil || next == plain {
		t.Fatalf("重置应换新口令，err=%v", err)
	}
	if err := Authenticate(db, "site-01", plain); !errors.Is(err, ErrAccountUnknown) {
		t.Fatal("旧口令应失效")
	}
	if err := Authenticate(db, "site-01", next); err != nil {
		t.Fatal(err)
	}

	list, err := ListAccounts(db)
	if err != nil || len(list) != 1 || list[0].Username != "site-01" || list[0].PasswordHash == "" {
		t.Fatalf("列表不符: %+v %v", list, err)
	}
	if err := DeleteAccount(db, "site-01"); err != nil {
		t.Fatal(err)
	}
	if err := Authenticate(db, "site-01", next); !errors.Is(err, ErrAccountUnknown) {
		t.Fatal("删除后应无法登录")
	}
}
