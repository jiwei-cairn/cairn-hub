package server

import (
	"crypto/subtle"
	_ "embed"
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/jiwei-cairn/cairn-hub/internal/enroll"
	"github.com/jiwei-cairn/cairn-hub/internal/hubstore"
	"github.com/jiwei-cairn/cairn-hub/internal/ingest"
	"github.com/jiwei-cairn/cairn-pkg/pack"
	"github.com/jiwei-cairn/cairn-pkg/trust"
)

//go:embed admin.html
var adminPage []byte

func mountAdmin(mux *http.ServeMux, srv *server) {
	mux.HandleFunc("GET /admin", func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "/admin/", http.StatusFound)
	})
	mux.HandleFunc("GET /admin/", srv.handleAdminPage)
	mux.HandleFunc("GET /admin/api/overview", srv.withAdmin(srv.handleAdminOverview))
	mux.HandleFunc("GET /admin/api/keys", srv.withAdmin(srv.handleAdminKeys))
	mux.HandleFunc("GET /admin/api/services", srv.withAdmin(srv.handleAdminServices))
	mux.HandleFunc("GET /admin/api/products", srv.withAdmin(srv.handleAdminProducts))
	mux.HandleFunc("POST /admin/api/publish", srv.withAdmin(srv.handleAdminPublish))
	mux.HandleFunc("POST /admin/api/publish-product", srv.withAdmin(srv.handleAdminPublishProduct))
	mux.HandleFunc("POST /admin/api/rescan", srv.withAdmin(srv.handleAdminRescan))
	mux.HandleFunc("GET /admin/api/certs", srv.withAdmin(srv.handleAdminCerts))
	mux.HandleFunc("POST /admin/api/certs", srv.withAdmin(srv.handleAdminIssue))
	mux.HandleFunc("POST /admin/api/certs/revoke", srv.withAdmin(srv.handleAdminRevoke))
}

func (s *server) handleAdminPage(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path != "/admin/" && r.URL.Path != "/admin/index.html" {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	_, _ = w.Write(adminPage)
}

func (s *server) withAdmin(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !adminAuthorized(r, s.adminToken) {
			writeAdminErr(w, http.StatusUnauthorized, "管理口令无效")
			return
		}
		next(w, r)
	}
}

func adminAuthorized(r *http.Request, token string) bool {
	got := strings.TrimSpace(r.Header.Get("X-Admin-Token"))
	if auth := r.Header.Get("Authorization"); strings.HasPrefix(auth, "Bearer ") {
		got = strings.TrimSpace(strings.TrimPrefix(auth, "Bearer "))
	}
	if token == "" || len(got) != len(token) {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(got), []byte(token)) == 1
}

func writeAdminErr(w http.ResponseWriter, status int, msg string) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]any{"code": status, "msg": msg})
}

type adminService struct {
	Name        string    `json:"name"`
	DisplayName string    `json:"displayName,omitempty"`
	Version     string    `json:"version"`
	Os          string    `json:"os"`
	Arch        string    `json:"arch"`
	SizeBytes   int64     `json:"sizeBytes"`
	ReleasedAt  time.Time `json:"releasedAt"`
}

type adminProduct struct {
	Name        string   `json:"name"`
	Version     string   `json:"version"`
	DisplayName string   `json:"displayName,omitempty"`
	Services    []string `json:"services"`
}

type adminCert struct {
	PlatformID string    `json:"platformId"`
	ExpiresAt  time.Time `json:"expiresAt"`
	IssuedAt   time.Time `json:"issuedAt"`
	Revoked    bool      `json:"revoked"`
}

func (s *server) handleAdminKeys(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, map[string]any{
		"identityKeyId":     s.keys.IdentityKeyID,
		"identityPublicKey": trust.EncodePublicKey(s.keys.IdentityPub),
		"contentKeyId":      s.keys.ContentKeyID,
		"contentPublicKey":  trust.EncodePublicKey(s.keys.ContentPub),
	})
}

func (s *server) handleAdminPublish(w http.ResponseWriter, r *http.Request) {
	s.adminPublish(w, r, ".cairnpkg", s.ing.Publish)
}

func (s *server) handleAdminPublishProduct(w http.ResponseWriter, r *http.Request) {
	s.adminPublish(w, r, ".cairnproduct", s.ing.PublishProduct)
}

func (s *server) adminPublish(w http.ResponseWriter, r *http.Request, suffix string, publish func(string) (*ingest.Result, error)) {
	path, err := saveUpload(w, r, suffix)
	if err != nil {
		writeAdminErr(w, http.StatusBadRequest, err.Error())
		return
	}
	defer os.Remove(path)
	res, err := publish(path)
	if err != nil {
		status := http.StatusBadRequest
		if errors.Is(err, ingest.ErrConflict) || errors.Is(err, ingest.ErrBrokenRefs) {
			status = http.StatusConflict
		}
		writeAdminErr(w, status, err.Error())
		return
	}
	writeJSON(w, res)
}

func (s *server) handleAdminOverview(w http.ResponseWriter, r *http.Request) {
	svcs, err := s.adminServices()
	if err != nil {
		writeAdminErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	prods, err := s.adminProducts()
	if err != nil {
		writeAdminErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	certs, err := s.adminCerts()
	if err != nil {
		writeAdminErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	active := 0
	for _, c := range certs {
		if !c.Revoked {
			active++
		}
	}
	writeJSON(w, map[string]any{
		"anonymous":   s.anonPublish,
		"packages":    len(svcs),
		"products":    len(prods),
		"certs":       len(certs),
		"certsActive": active,
	})
}

func (s *server) handleAdminServices(w http.ResponseWriter, r *http.Request) {
	svcs, err := s.adminServices()
	if err != nil {
		writeAdminErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, svcs)
}

func (s *server) handleAdminProducts(w http.ResponseWriter, r *http.Request) {
	prods, err := s.adminProducts()
	if err != nil {
		writeAdminErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, prods)
}

func (s *server) handleAdminRescan(w http.ResponseWriter, r *http.Request) {
	res, err := s.ing.Reindex()
	if err != nil {
		writeAdminErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, res)
}

func (s *server) handleAdminCerts(w http.ResponseWriter, r *http.Request) {
	certs, err := s.adminCerts()
	if err != nil {
		writeAdminErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, certs)
}

func (s *server) handleAdminIssue(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Name string `json:"name"`
		Days int    `json:"days"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&req); err != nil {
		writeAdminErr(w, http.StatusBadRequest, "请求体不是 JSON")
		return
	}
	days := req.Days
	if days == 0 {
		days = 365
	}
	issued, err := enroll.Issue(s.db, s.keys.IdentityPriv, s.keys.IdentityKeyID, req.Name, days, time.Now().UTC())
	if err != nil {
		status := http.StatusInternalServerError
		if errors.Is(err, enroll.ErrBadName) || errors.Is(err, enroll.ErrBadDays) {
			status = http.StatusBadRequest
		}
		writeAdminErr(w, status, err.Error())
		return
	}
	writeJSON(w, map[string]any{
		"platformId": issued.Cert.PlatformID,
		"expiresAt":  issued.Cert.ExpiresAt,
		"cert":       string(issued.Raw),
	})
}

func (s *server) handleAdminRevoke(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Name string `json:"name"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&req); err != nil {
		writeAdminErr(w, http.StatusBadRequest, "请求体不是 JSON")
		return
	}
	name := strings.TrimSpace(req.Name)
	if name == "" {
		writeAdminErr(w, http.StatusBadRequest, "缺少平台名")
		return
	}
	ok, err := hubstore.Revoke(s.db, name)
	if err != nil {
		writeAdminErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	if !ok {
		writeAdminErr(w, http.StatusNotFound, "没有处于有效状态的证书："+name)
		return
	}
	writeJSON(w, map[string]any{"platformId": name, "revoked": true})
}

func (s *server) adminServices() ([]adminService, error) {
	raw, err := os.ReadFile(filepath.Join(s.ing.CairnDir, "services", "index.json"))
	if err != nil {
		if os.IsNotExist(err) {
			return []adminService{}, nil
		}
		return nil, err
	}
	si, err := pack.ParseServicesIndex(raw)
	if err != nil {
		return nil, err
	}
	out := make([]adminService, 0, len(si.Packages))
	for _, e := range si.Packages {
		out = append(out, adminService{
			Name: e.Name, DisplayName: e.DisplayName, Version: e.Version,
			Os: e.Os, Arch: e.Arch, SizeBytes: e.SizeBytes, ReleasedAt: e.ReleasedAt,
		})
	}
	return out, nil
}

func (s *server) adminProducts() ([]adminProduct, error) {
	raw, err := os.ReadFile(filepath.Join(s.ing.CairnDir, "products", "index.json"))
	if err != nil {
		if os.IsNotExist(err) {
			return []adminProduct{}, nil
		}
		return nil, err
	}
	pi, err := pack.ParseProductsIndex(raw)
	if err != nil {
		return nil, err
	}
	out := make([]adminProduct, 0, len(pi.Products))
	for _, e := range pi.Products {
		refs := make([]string, 0, len(e.Services))
		for _, ref := range e.Services {
			refs = append(refs, ref.Name+"@"+ref.Version)
		}
		out = append(out, adminProduct{
			Name: e.Name, Version: e.Version, DisplayName: e.DisplayName, Services: refs,
		})
	}
	return out, nil
}

func (s *server) adminCerts() ([]adminCert, error) {
	list, err := hubstore.List(s.db)
	if err != nil {
		return nil, err
	}
	out := make([]adminCert, 0, len(list))
	for _, p := range list {
		out = append(out, adminCert{
			PlatformID: p.PlatformID, ExpiresAt: p.ExpiresAt, IssuedAt: p.IssuedAt, Revoked: p.Revoked,
		})
	}
	return out, nil
}
