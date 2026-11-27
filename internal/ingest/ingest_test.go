package ingest

import (
	"archive/zip"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/jiwei-cairn/cairn-hub/internal/pack"
	"github.com/jiwei-cairn/cairn-hub/internal/trust"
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

func TestResignAllRotatesKey(t *testing.T) {
	dir := t.TempDir()
	cairnDir := filepath.Join(dir, "root", "cairn")
	if err := os.MkdirAll(filepath.Join(cairnDir, "services"), 0o755); err != nil {
		t.Fatal(err)
	}
	pubA, privA, err := trust.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	gA := &Ingester{CairnDir: cairnDir, ContentPriv: privA, ContentKeyID: "content-old"}
	pkg := buildTestPkg(t, dir, "1.0.0", "resign-content")
	if _, err := gA.Publish(pkg); err != nil {
		t.Fatal(err)
	}
	released := releasedOf(t, cairnDir, "demo", "1.0.0")

	// 轮换：新密钥的发布器对同一目录重签全部包。
	pubB, privB, err := trust.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	gB := &Ingester{CairnDir: cairnDir, ContentPriv: privB, ContentKeyID: "content-new"}
	res, err := gB.ResignAll()
	if err != nil {
		t.Fatalf("重签失败: %v", err)
	}
	if res.Resigned != 1 || res.Skipped != 0 {
		t.Fatalf("应重签 1 个包、跳过 0，实际 %+v", res)
	}

	// 存量包签名已换成新密钥：新钥匙验得过，旧钥匙验不过。
	stored := filepath.Join(cairnDir, "services", "demo", "demo-1.0.0-linux-amd64.cairnpkg")
	p, err := pack.Open(stored)
	if err != nil {
		t.Fatal(err)
	}
	defer p.Close()
	if err := trust.VerifyManifest(p.Manifest, trust.KeyRing{"content-new": pubB}); err != nil {
		t.Fatalf("重签后新密钥应验证通过: %v", err)
	}
	if err := trust.VerifyManifest(p.Manifest, trust.KeyRing{"content-old": pubA}); err == nil {
		t.Fatal("重签后旧密钥不应再验证通过（旧签名须被整体替换）")
	}

	// 清单用新密钥签名，releasedAt 不漂移。
	idxRaw, err := os.ReadFile(filepath.Join(cairnDir, "services", "index.json"))
	if err != nil {
		t.Fatal(err)
	}
	si, err := pack.ParseServicesIndex(idxRaw)
	if err != nil {
		t.Fatal(err)
	}
	if err := trust.VerifyIndex(si, trust.KeyRing{"content-new": pubB}); err != nil {
		t.Fatalf("重签后清单应能用新密钥验证: %v", err)
	}
	if got := releasedOf(t, cairnDir, "demo", "1.0.0"); !got.Equal(released) {
		t.Fatalf("重签后 releasedAt 漂移：%v → %v", released, got)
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

/* ═══════════════════ 产品域 ═══════════════════ */

// writeProductZip 构造 .cairnproduct（manifest-only ZIP，manifest 首条目）。
func writeProductZip(t *testing.T, path string, m *pack.ProductManifest) {
	t.Helper()
	m.Schema = 1
	raw, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	fw, err := os.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	zw := zip.NewWriter(fw)
	w, err := zw.CreateHeader(&zip.FileHeader{Name: "manifest.json", Method: zip.Deflate})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := w.Write(raw); err != nil {
		t.Fatal(err)
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := fw.Close(); err != nil {
		t.Fatal(err)
	}
}

func productManifest(name, version string, refs ...pack.ProductServiceRef) *pack.ProductManifest {
	return &pack.ProductManifest{Schema: 1, Name: name, Version: version, Services: refs}
}

func TestPublishProduct(t *testing.T) {
	dir := t.TempDir()
	cairnDir := filepath.Join(dir, "root", "cairn")
	if err := os.MkdirAll(filepath.Join(cairnDir, "services"), 0o755); err != nil {
		t.Fatal(err)
	}
	_, priv, _ := trust.GenerateKey()
	g := &Ingester{CairnDir: cairnDir, ContentPriv: priv, ContentKeyID: "release-test"}

	// 前置：发布一个服务包（产品引用它）。
	pkg := buildTestPkg(t, dir, "1.0.0", "content-v1")
	if _, err := g.Publish(pkg); err != nil {
		t.Fatal(err)
	}
	refs := []pack.ProductServiceRef{{Name: "demo", Version: "1.0.0"}}

	// 正常发布。
	prod := filepath.Join(dir, "suite.cairnproduct")
	writeProductZip(t, prod, productManifest("energy-suite", "1.0.0", refs...))
	res, err := g.PublishProduct(prod)
	if err != nil {
		t.Fatalf("产品发布失败: %v", err)
	}
	if res.Idempotent || res.Canonical != "products/energy-suite/energy-suite-1.0.0.cairnproduct" {
		t.Fatalf("结果不符: %+v", res)
	}

	// 同内容重复发布 → 幂等。
	prod2 := filepath.Join(dir, "suite-again.cairnproduct")
	writeProductZip(t, prod2, productManifest("energy-suite", "1.0.0", refs...))
	res2, err := g.PublishProduct(prod2)
	if err != nil {
		t.Fatalf("重复发布失败: %v", err)
	}
	if !res2.Idempotent {
		t.Fatal("同内容重复发布应幂等")
	}

	// 同名同版本不同内容 → 冲突。
	prod3 := filepath.Join(dir, "suite-conflict.cairnproduct")
	m3 := productManifest("energy-suite", "1.0.0", refs...)
	m3.DisplayName = "不同内容"
	writeProductZip(t, prod3, m3)
	if _, err := g.PublishProduct(prod3); !errors.Is(err, ErrConflict) {
		t.Fatalf("同名同版本异内容应冲突，实际 %v", err)
	}

	// 引用悬空 → ErrBrokenRefs。
	prod4 := filepath.Join(dir, "suite-broken.cairnproduct")
	writeProductZip(t, prod4, productManifest("bad-suite", "1.0.0",
		pack.ProductServiceRef{Name: "demo", Version: "9.9.9"}))
	if _, err := g.PublishProduct(prod4); !errors.Is(err, ErrBrokenRefs) {
		t.Fatalf("引用悬空应拒绝，实际 %v", err)
	}

	// 多条目产品包 → 拒绝（H3：manifest-only）。
	prod5 := filepath.Join(dir, "suite-extra.cairnproduct")
	fw, _ := os.Create(prod5)
	zw := zip.NewWriter(fw)
	w, _ := zw.CreateHeader(&zip.FileHeader{Name: "manifest.json", Method: zip.Deflate})
	raw, _ := json.Marshal(productManifest("extra-suite", "1.0.0", refs...))
	_, _ = w.Write(raw)
	w2, _ := zw.CreateHeader(&zip.FileHeader{Name: "README.md", Method: zip.Deflate})
	_, _ = w2.Write([]byte("extra"))
	_ = zw.Close()
	_ = fw.Close()
	if _, err := g.PublishProduct(prod5); err == nil {
		t.Fatal("多条目产品包应被拒绝")
	}
}

func TestProductsIndexReal(t *testing.T) {
	dir := t.TempDir()
	cairnDir := filepath.Join(dir, "root", "cairn")
	if err := os.MkdirAll(filepath.Join(cairnDir, "services"), 0o755); err != nil {
		t.Fatal(err)
	}
	pub, priv, _ := trust.GenerateKey()
	ring := trust.KeyRing{"release-test": pub}
	g := &Ingester{CairnDir: cairnDir, ContentPriv: priv, ContentKeyID: "release-test"}

	// 前置：服务 demo 1.0.0。
	if _, err := g.Publish(buildTestPkg(t, dir, "1.0.0", "v1")); err != nil {
		t.Fatal(err)
	}

	// 手工放置两个产品（一个引用正常、一个引用悬空）。
	okDir := filepath.Join(cairnDir, "products", "ok-suite")
	if err := os.MkdirAll(okDir, 0o755); err != nil {
		t.Fatal(err)
	}
	writeProductZip(t, filepath.Join(okDir, "ok-suite-1.0.0.cairnproduct"),
		productManifest("ok-suite", "1.0.0", pack.ProductServiceRef{Name: "demo", Version: "1.0.0"}))
	badDir := filepath.Join(cairnDir, "products", "bad-suite")
	if err := os.MkdirAll(badDir, 0o755); err != nil {
		t.Fatal(err)
	}
	writeProductZip(t, filepath.Join(badDir, "bad-suite-1.0.0.cairnproduct"),
		productManifest("bad-suite", "1.0.0", pack.ProductServiceRef{Name: "demo", Version: "8.8.8"}))

	res, err := g.Reindex()
	if err != nil {
		t.Fatal(err)
	}
	if res.Products != 1 || res.Skipped != 1 {
		t.Fatalf("应 1 个产品入册、1 个悬空跳过，实际 products=%d skipped=%d", res.Products, res.Skipped)
	}

	// products/index.json：真实结构 + 签名可验证 + 无 placeholder。
	piRaw, err := os.ReadFile(filepath.Join(cairnDir, "products", "index.json"))
	if err != nil {
		t.Fatal(err)
	}
	pi, err := pack.ParseProductsIndex(piRaw)
	if err != nil {
		t.Fatal(err)
	}
	if len(pi.Products) != 1 || pi.Products[0].Name != "ok-suite" {
		t.Fatalf("产品清单条目不符: %+v", pi.Products)
	}
	if err := trust.VerifyProductsIndex(pi, ring); err != nil {
		t.Fatalf("产品清单签名验证失败: %v", err)
	}

	// 根索引：products 域真实计数、无 placeholder。
	rootRaw, err := os.ReadFile(filepath.Join(cairnDir, "index.json"))
	if err != nil {
		t.Fatal(err)
	}
	var rootIdx map[string]any
	if err := json.Unmarshal(rootRaw, &rootIdx); err != nil {
		t.Fatal(err)
	}
	prodDomain := rootIdx["domains"].(map[string]any)["products"].(map[string]any)
	if prodDomain["count"].(float64) != 1 {
		t.Fatalf("根索引 products 计数应为 1，实际 %v", prodDomain["count"])
	}
	if _, has := prodDomain["placeholder"]; has {
		t.Fatal("products 域不应再有 placeholder")
	}

	// releasedAt 幂等：重扫后不漂移。
	first := pi.Products[0].ReleasedAt
	if _, err := g.Reindex(); err != nil {
		t.Fatal(err)
	}
	pi2Raw, _ := os.ReadFile(filepath.Join(cairnDir, "products", "index.json"))
	pi2, err := pack.ParseProductsIndex(pi2Raw)
	if err != nil {
		t.Fatal(err)
	}
	if !pi2.Products[0].ReleasedAt.Equal(first) {
		t.Fatalf("重扫后产品 releasedAt 漂移：%v → %v", first, pi2.Products[0].ReleasedAt)
	}
}
