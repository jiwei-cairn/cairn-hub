package ingest

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/jiwei-cairn/cairn-pkg/pack"
	"github.com/jiwei-cairn/cairn-pkg/trust"
)

// buildTestPkg 构造一个最小合法包（内容可控，用于冲突判定）。
func buildTestPkg(t *testing.T, dir, version, content string) string {
	t.Helper()
	bin := filepath.Join(dir, "bin-"+version)
	if err := os.WriteFile(bin, []byte(content), 0o755); err != nil {
		t.Fatal(err)
	}
	out := filepath.Join(dir, "demo-"+version+"-linux-amd64.cairnpkg")
	if _, err := pack.Build(pack.BuildOptions{
		Name: "demo", Version: version, Os: "linux", Arch: "amd64", Entrypoint: "bin/demo",
	}, []pack.SourceFile{{SrcPath: bin, PkgPath: "bin/demo", Role: pack.RoleBinary}}, out); err != nil {
		t.Fatal(err)
	}
	return out
}

func releasedOf(t *testing.T, cairnDir, name, ver string) time.Time {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(cairnDir, "services", "index.json"))
	if err != nil {
		t.Fatal(err)
	}
	si, err := pack.ParseServicesIndex(raw)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range si.Packages {
		if e.Name == name && e.Version == ver {
			return e.ReleasedAt
		}
	}
	t.Fatalf("清单中找不到 %s %s", name, ver)
	return time.Time{}
}

func TestPublishFlow(t *testing.T) {
	dir := t.TempDir()
	cairnDir := filepath.Join(dir, "root", "cairn")
	if err := os.MkdirAll(filepath.Join(cairnDir, "services"), 0o755); err != nil {
		t.Fatal(err)
	}
	pub, priv, err := trust.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	g := &Ingester{CairnDir: cairnDir, ContentPriv: priv, ContentKeyID: "release-test"}

	// 首次发布。
	pkg := buildTestPkg(t, dir, "1.0.0", "content-v1")
	res, err := g.Publish(pkg)
	if err != nil {
		t.Fatalf("首次发布失败: %v", err)
	}
	if res.Idempotent {
		t.Fatal("首次发布不应走幂等路径")
	}

	// 落位文件存在，manifest 已签名且验签通过。
	stored := filepath.Join(cairnDir, "services", "demo", "demo-1.0.0-linux-amd64.cairnpkg")
	p, err := pack.Open(stored)
	if err != nil {
		t.Fatal(err)
	}
	defer p.Close()
	ring := trust.KeyRing{"release-test": pub}
	if err := trust.VerifyManifest(p.Manifest, ring); err != nil {
		t.Fatalf("落位包签名验证失败: %v", err)
	}

	// 清单已生成且带签名、可验证。
	idxRaw, err := os.ReadFile(filepath.Join(cairnDir, "services", "index.json"))
	if err != nil {
		t.Fatal(err)
	}
	si, err := pack.ParseServicesIndex(idxRaw)
	if err != nil {
		t.Fatal(err)
	}
	if len(si.Packages) != 1 {
		t.Fatalf("清单应有一条，实际 %d", len(si.Packages))
	}
	if si.Packages[0].MinPlatformVersion != "" {
		// 本用例未设置 minPlatformVersion，确认字段链路存在即可（InspectPkg 透传）。
		t.Fatal("未声明的 minPlatformVersion 应为空")
	}
	if err := trust.VerifyIndex(si, ring); err != nil {
		t.Fatalf("清单签名验证失败: %v", err)
	}
	// 根索引存在。
	if _, err := os.Stat(filepath.Join(cairnDir, "index.json")); err != nil {
		t.Fatalf("根索引未生成: %v", err)
	}

	// 同内容重复上传 → 幂等。
	res2, err := g.Publish(pkg)
	if err != nil {
		t.Fatalf("重复发布失败: %v", err)
	}
	if !res2.Idempotent {
		t.Fatal("同四元组同内容重复上传应为幂等")
	}

	// 同四元组不同内容 → 冲突。
	pkg2 := buildTestPkg(t, dir, "1.0.0", "content-v2-DIFFERENT")
	if _, err := g.Publish(pkg2); err == nil {
		t.Fatal("同版本不同内容应冲突")
	}

	// 新版本发布成功。
	pkg3 := buildTestPkg(t, dir, "1.1.0", "content-v3")
	if _, err := g.Publish(pkg3); err != nil {
		t.Fatalf("新版本发布失败: %v", err)
	}

	// releasedAt 保留：重扫后旧条目的发布时间不漂移。
	first := releasedOf(t, cairnDir, "demo", "1.0.0")
	if _, err := g.Reindex(); err != nil {
		t.Fatal(err)
	}
	if got := releasedOf(t, cairnDir, "demo", "1.0.0"); !got.Equal(first) {
		t.Fatalf("重扫后 releasedAt 漂移：%v → %v", first, got)
	}
}

func TestReindexSkipsBadPackage(t *testing.T) {
	dir := t.TempDir()
	cairnDir := filepath.Join(dir, "cairn")
	svcDir := filepath.Join(cairnDir, "services")
	if err := os.MkdirAll(svcDir, 0o755); err != nil {
		t.Fatal(err)
	}
	// 坏包：不是 zip。
	if err := os.WriteFile(filepath.Join(svcDir, "broken.cairnpkg"), []byte("not a zip"), 0o644); err != nil {
		t.Fatal(err)
	}
	_, priv, _ := trust.GenerateKey()
	g := &Ingester{CairnDir: cairnDir, ContentPriv: priv, ContentKeyID: "k"}
	res, err := g.Reindex()
	if err != nil {
		t.Fatalf("坏包不应阻断重扫: %v", err)
	}
	if res.Skipped != 1 || res.Packages != 0 {
		t.Fatalf("应跳过 1 个坏包，实际 skipped=%d packages=%d", res.Skipped, res.Packages)
	}
}
