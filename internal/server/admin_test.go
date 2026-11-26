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
	"github.com/jiwei-cairn/cairn-pkg/pack"
)

func newAdminServer(t *testing.T) *httptest.Server {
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
	srv := &server{
		keys: ks, db: db,
		ing: &ingest.Ingester{
			CairnDir: cairn, ContentPriv: ks.ContentPriv, ContentKeyID: ks.ContentKeyID,
		},
		adminToken: "test-token",
	}
	if _, err := srv.ing.Reindex(); err != nil {
		t.Fatal(err)
	}
	mux := http.NewServeMux()
	mountAdmin(mux, srv)
	mountPublish(mux, srv, true)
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

func TestAdminPageAndCerts(t *testing.T) {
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

	issued := adminDo(t, srv, http.MethodPost, "/admin/api/certs", "test-token", map[string]any{
		"name": "site-01", "days": 30,
	})
	defer issued.Body.Close()
	if issued.StatusCode != http.StatusOK {
		t.Fatalf("签发 %d", issued.StatusCode)
	}
	var env struct {
		Code int `json:"code"`
		Data struct {
			PlatformID string `json:"platformId"`
			Cert       string `json:"cert"`
		} `json:"data"`
	}
	if err := json.NewDecoder(issued.Body).Decode(&env); err != nil {
		t.Fatal(err)
	}
	if env.Code != 0 || env.Data.PlatformID != "site-01" || env.Data.Cert == "" {
		t.Fatalf("签发结果不符: %+v", env)
	}

	revoked := adminDo(t, srv, http.MethodPost, "/admin/api/certs/revoke", "test-token", map[string]any{"name": "site-01"})
	defer revoked.Body.Close()
	if revoked.StatusCode != http.StatusOK {
		t.Fatalf("吊销 %d", revoked.StatusCode)
	}
	list := adminDo(t, srv, http.MethodGet, "/admin/api/certs", "test-token", nil)
	defer list.Body.Close()
	var certs struct {
		Data []adminCert `json:"data"`
	}
	if err := json.NewDecoder(list.Body).Decode(&certs); err != nil {
		t.Fatal(err)
	}
	if len(certs.Data) != 1 || !certs.Data[0].Revoked {
		t.Fatalf("吊销后列表不符: %+v", certs.Data)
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

func TestAdminKeysAndPublish(t *testing.T) {
	srv := newAdminServer(t)
	defer srv.Close()

	denied := adminDo(t, srv, http.MethodGet, "/admin/api/keys", "", nil)
	defer denied.Body.Close()
	if denied.StatusCode != http.StatusUnauthorized {
		t.Fatalf("无口令查看密钥应 401，实际 %d", denied.StatusCode)
	}

	keysResp := adminDo(t, srv, http.MethodGet, "/admin/api/keys", "test-token", nil)
	defer keysResp.Body.Close()
	if keysResp.StatusCode != http.StatusOK {
		t.Fatalf("密钥 %d", keysResp.StatusCode)
	}
	var keysEnv struct {
		Data struct {
			IdentityKeyID    string `json:"identityKeyId"`
			ContentKeyID     string `json:"contentKeyId"`
			ContentPublicKey string `json:"contentPublicKey"`
		} `json:"data"`
	}
	if err := json.NewDecoder(keysResp.Body).Decode(&keysEnv); err != nil {
		t.Fatal(err)
	}
	if keysEnv.Data.IdentityKeyID == "" || keysEnv.Data.ContentKeyID == "" || keysEnv.Data.ContentPublicKey == "" {
		t.Fatalf("密钥响应不完整: %+v", keysEnv.Data)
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
