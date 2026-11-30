package server

import (
	"archive/zip"
	"bytes"
	"encoding/json"
	"io"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"

	"github.com/jiwei-cairn/cairn-hub/internal/hubstore"
	"github.com/jiwei-cairn/cairn-hub/internal/ingest"
	"github.com/jiwei-cairn/cairn-hub/internal/keys"
	"github.com/jiwei-cairn/cairn-hub/internal/pack"
)

func newAdminServer(t *testing.T) *httptest.Server {
	t.Helper()
	return newTestHub(t, true)
}

func newTestHub(t *testing.T, anon bool) *httptest.Server {
	t.Helper()
	dir := t.TempDir()
	ks, err := keys.Ensure(filepath.Join(dir, "data"))
	if err != nil {
		t.Fatal(err)
	}
	db, err := hubstore.Open(filepath.Join(dir, "data", "hub.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = hubstore.Close(db) })
	cairn := filepath.Join(dir, "cairn")
	if err := os.MkdirAll(filepath.Join(cairn, "services"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(cairn, "hello.txt"), []byte("ok"), 0o644); err != nil {
		t.Fatal(err)
	}
	srv := &server{
		keys: ks, db: db,
		ing: &ingest.Ingester{
			CairnDir: cairn, ContentPriv: ks.ContentPriv, ContentKeyID: ks.ContentKeyID,
		},
		anonPublish: anon,
		adminToken:  "test-token",
	}
	if _, err := srv.ing.Reindex(); err != nil {
		t.Fatal(err)
	}
	mux := http.NewServeMux()
	mountAdmin(mux, srv)
	cairnFiles := http.StripPrefix("/cairn/", http.FileServer(http.Dir(cairn)))
	if anon {
		mux.Handle("GET /cairn/", cairnFiles)
	} else {
		mux.Handle("GET /cairn/", srv.withAccessHandler(cairnFiles))
	}
	mountPublish(mux, srv, anon)
	mux.HandleFunc("GET /healthz", srv.handleHealthz)
	return httptest.NewServer(mux)
}

func adminDo(t *testing.T, srv *httptest.Server, method, path, token string, body any) *http.Response {
	t.Helper()
	var buf bytes.Buffer
	if body != nil {
		if err := json.NewEncoder(&buf).Encode(body); err != nil {
			t.Fatal(err)
		}
	}
	req, err := http.NewRequest(method, srv.URL+path, &buf)
	if err != nil {
		t.Fatal(err)
	}
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := srv.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	return resp
}

// TestPublicKeyDelivery 公钥交付模型守卫：healthz 不得公开内容公钥；
// 创建/重置账户的响应必须附带公钥与钥匙编号（一次性交付给客户导入平台）。
func TestPublicKeyDelivery(t *testing.T) {
	srv := newAdminServer(t)
	defer srv.Close()

	hz, err := srv.Client().Get(srv.URL + "/healthz")
	if err != nil {
		t.Fatal(err)
	}
	defer hz.Body.Close()
	var health map[string]any
	if err := json.NewDecoder(hz.Body).Decode(&health); err != nil {
		t.Fatal(err)
	}
	if _, ok := health["contentKeyId"]; ok {
		t.Fatal("healthz 不应再公开 contentKeyId（公钥随账户交付）")
	}
	if _, ok := health["contentPublicKey"]; ok {
		t.Fatal("healthz 不应再公开 contentPublicKey（公钥随账户交付）")
	}

	for _, tc := range []struct {
		path string
		body map[string]any
	}{
		{"/admin/api/users", map[string]any{"username": "site-key"}},
		{"/admin/api/users/reset", map[string]any{"username": "site-key"}},
	} {
		resp := adminDo(t, srv, http.MethodPost, tc.path, "test-token", tc.body)
		var env struct {
			Code int `json:"code"`
			Data struct {
				Password         string `json:"password"`
				ContentKeyID     string `json:"contentKeyId"`
				ContentPublicKey string `json:"contentPublicKey"`
			} `json:"data"`
		}
		err := json.NewDecoder(resp.Body).Decode(&env)
		resp.Body.Close()
		if err != nil {
			t.Fatal(err)
		}
		if env.Code != 0 || env.Data.Password == "" {
			t.Fatalf("%s 应成功并发口令一次，实际 %+v", tc.path, env)
		}
		if env.Data.ContentKeyID == "" || env.Data.ContentPublicKey == "" {
			t.Fatalf("%s 响应应附带内容公钥与钥匙编号，实际 %+v", tc.path, env.Data)
		}
	}
}

func TestAdminPageAndUsers(t *testing.T) {
	srv := newAdminServer(t)
	defer srv.Close()

	page, err := srv.Client().Get(srv.URL + "/admin/")
	if err != nil {
		t.Fatal(err)
	}
	defer page.Body.Close()
	if page.StatusCode != http.StatusOK {
		t.Fatalf("管理页 %d", page.StatusCode)
	}

	denied := adminDo(t, srv, http.MethodGet, "/admin/api/overview", "", nil)
	defer denied.Body.Close()
	if denied.StatusCode != http.StatusUnauthorized {
		t.Fatalf("无口令应 401，实际 %d", denied.StatusCode)
	}

	ov := adminDo(t, srv, http.MethodGet, "/admin/api/overview", "test-token", nil)
	defer ov.Body.Close()
	if ov.StatusCode != http.StatusOK {
		t.Fatalf("概览 %d", ov.StatusCode)
	}

	issued := adminDo(t, srv, http.MethodPost, "/admin/api/users", "test-token", map[string]any{
		"username": "site-01",
	})
	defer issued.Body.Close()
	if issued.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(issued.Body)
		t.Fatalf("添加账户 %d %s", issued.StatusCode, body)
	}
	var env struct {
		Code int `json:"code"`
		Data struct {
			Username string `json:"username"`
			Password string `json:"password"`
		} `json:"data"`
	}
	if err := json.NewDecoder(issued.Body).Decode(&env); err != nil {
		t.Fatal(err)
	}
	if env.Code != 0 || env.Data.Username != "site-01" || env.Data.Password == "" {
		t.Fatalf("添加结果不符: %+v", env)
	}

	disabled := adminDo(t, srv, http.MethodPost, "/admin/api/users/disable", "test-token", map[string]any{
		"username": "site-01", "disabled": true,
	})
	defer disabled.Body.Close()
	if disabled.StatusCode != http.StatusOK {
		t.Fatalf("停用 %d", disabled.StatusCode)
	}
	list := adminDo(t, srv, http.MethodGet, "/admin/api/users", "test-token", nil)
	defer list.Body.Close()
	var users struct {
		Data []adminAccount `json:"data"`
	}
	if err := json.NewDecoder(list.Body).Decode(&users); err != nil {
		t.Fatal(err)
	}
	if len(users.Data) != 1 || !users.Data[0].Disabled || users.Data[0].Username != "site-01" {
		t.Fatalf("停用后列表不符: %+v", users.Data)
	}
}

func TestHealthzAndPublishMethod(t *testing.T) {
	srv := newAdminServer(t)
	defer srv.Close()

	health, err := srv.Client().Get(srv.URL + "/healthz")
	if err != nil {
		t.Fatal(err)
	}
	defer health.Body.Close()
	if health.StatusCode != http.StatusOK {
		t.Fatalf("healthz %d", health.StatusCode)
	}
	var info struct {
		Server     string `json:"server"`
		APIVersion int    `json:"apiVersion"`
	}
	if err := json.NewDecoder(health.Body).Decode(&info); err != nil {
		t.Fatal(err)
	}
	if info.Server != "cairn-hub" || info.APIVersion != APIVersion {
		t.Fatalf("healthz 不符: %+v", info)
	}

	getPublish, err := srv.Client().Get(srv.URL + "/publish")
	if err != nil {
		t.Fatal(err)
	}
	defer getPublish.Body.Close()
	if getPublish.StatusCode != http.StatusMethodNotAllowed {
		t.Fatalf("GET /publish 应 405，实际 %d", getPublish.StatusCode)
	}
}

func TestAdminPublish(t *testing.T) {
	srv := newAdminServer(t)
	defer srv.Close()

	denied := adminDo(t, srv, http.MethodGet, "/admin/api/users", "", nil)
	defer denied.Body.Close()
	if denied.StatusCode != http.StatusUnauthorized {
		t.Fatalf("无口令查看账户应 401，实际 %d", denied.StatusCode)
	}

	dir := t.TempDir()
	bin := filepath.Join(dir, "demo-bin")
	if err := os.WriteFile(bin, []byte("content-v1"), 0o755); err != nil {
		t.Fatal(err)
	}
	pkgPath := filepath.Join(dir, "demo-1.0.0-linux-amd64.cairnpkg")
	if _, err := pack.Build(pack.BuildOptions{
		Name: "demo", Version: "1.0.0", Os: "linux", Arch: "amd64", Entrypoint: "bin/demo",
	}, []pack.SourceFile{{SrcPath: bin, PkgPath: "bin/demo", Role: pack.RoleBinary}}, pkgPath); err != nil {
		t.Fatal(err)
	}
	published := adminUpload(t, srv, "/admin/api/publish", pkgPath)
	defer published.Body.Close()
	if published.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(published.Body)
		t.Fatalf("发布服务包 %d %s", published.StatusCode, body)
	}

	prodPath := filepath.Join(dir, "suite-1.0.0.cairnproduct")
	writeAdminProduct(t, prodPath)
	prodResp := adminUpload(t, srv, "/admin/api/publish-product", prodPath)
	defer prodResp.Body.Close()
	if prodResp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(prodResp.Body)
		t.Fatalf("发布产品 %d %s", prodResp.StatusCode, body)
	}

	list := adminDo(t, srv, http.MethodGet, "/admin/api/services", "test-token", nil)
	defer list.Body.Close()
	var svcs struct {
		Data []adminService `json:"data"`
	}
	if err := json.NewDecoder(list.Body).Decode(&svcs); err != nil {
		t.Fatal(err)
	}
	if len(svcs.Data) != 1 || svcs.Data[0].Name != "demo" {
		t.Fatalf("发布后服务列表不符: %+v", svcs.Data)
	}
}

func TestBusinessAccountGatesUpgradeAndPublish(t *testing.T) {
	srv := newTestHub(t, false)
	defer srv.Close()

	created := adminDo(t, srv, http.MethodPost, "/admin/api/users", "test-token", map[string]any{"username": "site-01"})
	defer created.Body.Close()
	var env struct {
		Data struct {
			Password string `json:"password"`
		} `json:"data"`
	}
	if created.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(created.Body)
		t.Fatalf("添加账户 %d %s", created.StatusCode, body)
	}
	if err := json.NewDecoder(created.Body).Decode(&env); err != nil {
		t.Fatal(err)
	}

	open := srv.Client().Get
	market, err := open(srv.URL + "/v1/market/hello.txt")
	if err != nil {
		t.Fatal(err)
	}
	defer market.Body.Close()
	if market.StatusCode != http.StatusOK {
		t.Fatalf("市场应公开，实际 %d", market.StatusCode)
	}

	upgrade, err := open(srv.URL + "/cairn/hello.txt")
	if err != nil {
		t.Fatal(err)
	}
	defer upgrade.Body.Close()
	if upgrade.StatusCode != http.StatusUnauthorized {
		t.Fatalf("无账户升级应 401，实际 %d", upgrade.StatusCode)
	}

	req, err := http.NewRequest(http.MethodGet, srv.URL+"/cairn/hello.txt", nil)
	if err != nil {
		t.Fatal(err)
	}
	req.SetBasicAuth("site-01", env.Data.Password)
	okResp, err := srv.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer okResp.Body.Close()
	if okResp.StatusCode != http.StatusOK {
		t.Fatalf("正确账户升级应 200，实际 %d", okResp.StatusCode)
	}

	pub, err := http.NewRequest(http.MethodPost, srv.URL+"/publish", nil)
	if err != nil {
		t.Fatal(err)
	}
	pubResp, err := srv.Client().Do(pub)
	if err != nil {
		t.Fatal(err)
	}
	defer pubResp.Body.Close()
	if pubResp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("无账户发布应 401，实际 %d", pubResp.StatusCode)
	}

	disabled := adminDo(t, srv, http.MethodPost, "/admin/api/users/disable", "test-token", map[string]any{
		"username": "site-01", "disabled": true,
	})
	defer disabled.Body.Close()
	req.SetBasicAuth("site-01", env.Data.Password)
	blocked, err := srv.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer blocked.Body.Close()
	if blocked.StatusCode != http.StatusForbidden {
		t.Fatalf("停用账户升级应 403，实际 %d", blocked.StatusCode)
	}
}

func adminUpload(t *testing.T, srv *httptest.Server, path, filePath string) *http.Response {
	t.Helper()
	var buf bytes.Buffer
	mw := multipart.NewWriter(&buf)
	fw, err := mw.CreateFormFile("file", filepath.Base(filePath))
	if err != nil {
		t.Fatal(err)
	}
	src, err := os.Open(filePath)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := io.Copy(fw, src); err != nil {
		src.Close()
		t.Fatal(err)
	}
	src.Close()
	if err := mw.Close(); err != nil {
		t.Fatal(err)
	}
	req, err := http.NewRequest(http.MethodPost, srv.URL+path, &buf)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer test-token")
	req.Header.Set("Content-Type", mw.FormDataContentType())
	resp, err := srv.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	return resp
}

func writeAdminProduct(t *testing.T, path string) {
	t.Helper()
	raw, err := json.Marshal(map[string]any{
		"schema": 1, "name": "energy-suite", "version": "1.0.0",
		"services": []map[string]string{{"name": "demo", "version": "1.0.0"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	fw, err := os.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	zw := zip.NewWriter(fw)
	w, err := zw.Create("manifest.json")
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
