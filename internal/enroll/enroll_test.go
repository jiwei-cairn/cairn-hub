package enroll

import (
	"errors"
	"path/filepath"
	"testing"
	"time"

	"github.com/jiwei-cairn/cairn-hub/internal/hubstore"
	"github.com/jiwei-cairn/cairn-hub/internal/keys"
)

func TestIssueReplacesPreviousCert(t *testing.T) {
	dir := t.TempDir()
	ks, err := keys.Ensure(dir)
	if err != nil {
		t.Fatal(err)
	}
	db, err := hubstore.Open(filepath.Join(dir, "hub.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = hubstore.Close(db) }()

	now := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	first, err := Issue(db, ks.IdentityPriv, ks.IdentityKeyID, "site-01", 30, now)
	if err != nil {
		t.Fatal(err)
	}
	if err := hubstore.CertCurrent(db, "site-01", first.Cert.ID); err != nil {
		t.Fatal(err)
	}

	second, err := Issue(db, ks.IdentityPriv, ks.IdentityKeyID, "site-01", 30, now)
	if err != nil {
		t.Fatal(err)
	}
	if err := hubstore.CertCurrent(db, "site-01", first.Cert.ID); !errors.Is(err, hubstore.ErrCertReplaced) {
		t.Fatalf("旧证书应失效，实际 %v", err)
	}
	if err := hubstore.CertCurrent(db, "site-01", second.Cert.ID); err != nil {
		t.Fatal(err)
	}
	if first.Cert.ID == second.Cert.ID {
		t.Fatal("再次签发应更换证书 id")
	}

	if _, err := Issue(db, ks.IdentityPriv, ks.IdentityKeyID, "bad name", 30, now); !errors.Is(err, ErrBadName) {
		t.Fatalf("非法平台名应拒绝，实际 %v", err)
	}
	if _, err := Issue(db, ks.IdentityPriv, ks.IdentityKeyID, "site-02", 0, now); !errors.Is(err, ErrBadDays) {
		t.Fatalf("非法天数应拒绝，实际 %v", err)
	}
}
