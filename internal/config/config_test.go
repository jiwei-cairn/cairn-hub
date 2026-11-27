package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestLoadCreatesDefault(t *testing.T) {
	dir := t.TempDir()
	cfg, path, created, err := Load(dir, filepath.Join(dir, "go-build123"))
	if err != nil {
		t.Fatal(err)
	}
	if !created {
		t.Fatal("expected default file to be created")
	}
	if path != filepath.Join(dir, FileName) {
		t.Fatalf("path = %s", path)
	}
	if cfg.Addr != ":8090" || cfg.AnonPublish || cfg.Faults || cfg.AdminToken != "" {
		t.Fatalf("defaults = %+v", cfg)
	}
	if cfg.Root != filepath.Join(dir, "ota-root") || cfg.Data != filepath.Join(dir, "hub-data") {
		t.Fatalf("paths = %+v", cfg)
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(raw), "adminToken") {
		t.Fatal("template missing adminToken")
	}
}

func TestLoadCwdWinsOverExe(t *testing.T) {
	cwd := t.TempDir()
	exe := t.TempDir()
	if err := os.WriteFile(filepath.Join(cwd, FileName), []byte("addr: \":1\"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(exe, FileName), []byte("addr: \":2\"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	cfg, path, created, err := Load(cwd, exe)
	if err != nil {
		t.Fatal(err)
	}
	if created || path != filepath.Join(cwd, FileName) || cfg.Addr != ":1" {
		t.Fatalf("created=%v path=%s cfg=%+v", created, path, cfg)
	}
}

func TestLoadFallsBackToExeDir(t *testing.T) {
	cwd := t.TempDir()
	exe := t.TempDir()
	if err := os.WriteFile(filepath.Join(exe, FileName), []byte("root: store\naddr: \":9\"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	cfg, path, created, err := Load(cwd, exe)
	if err != nil {
		t.Fatal(err)
	}
	if created || path != filepath.Join(exe, FileName) {
		t.Fatalf("created=%v path=%s", created, path)
	}
	if cfg.Addr != ":9" || cfg.Root != filepath.Join(exe, "store") {
		t.Fatalf("cfg = %+v", cfg)
	}
	if _, err := os.Stat(filepath.Join(cwd, FileName)); !os.IsNotExist(err) {
		t.Fatal("cwd should not gain a config when the executable directory has one")
	}
}

func TestLoadRejectsUnknownField(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, FileName), []byte("anon-publish: true\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	_, _, _, err := Load(dir, "")
	if err == nil || !strings.Contains(err.Error(), "anon-publish") {
		t.Fatalf("err = %v", err)
	}
}

func TestLoadRequiresTLSPair(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, FileName), []byte("tlsCert: cert.pem\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	_, _, _, err := Load(dir, "")
	if err == nil || !strings.Contains(err.Error(), "tlsCert") {
		t.Fatalf("err = %v", err)
	}
}

func TestLoadKeepsAbsolutePaths(t *testing.T) {
	dir := t.TempDir()
	data := filepath.Join(dir, "keep-me")
	body := "data: " + quote(data) + "\nadminToken: fixed\nanonPublish: true\nfaults: true\n"
	if err := os.WriteFile(filepath.Join(dir, FileName), []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
	cfg, _, _, err := Load(dir, "")
	if err != nil {
		t.Fatal(err)
	}
	if filepath.Clean(cfg.Data) != filepath.Clean(data) || cfg.AdminToken != "fixed" || !cfg.AnonPublish || !cfg.Faults {
		t.Fatalf("cfg = %+v", cfg)
	}
}

func quote(p string) string {
	return "'" + filepath.ToSlash(p) + "'"
}
