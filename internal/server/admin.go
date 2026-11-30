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

	"github.com/jiwei-cairn/cairn-hub/internal/hubstore"
	"github.com/jiwei-cairn/cairn-hub/internal/ingest"
	"github.com/jiwei-cairn/cairn-hub/internal/pack"
	"github.com/jiwei-cairn/cairn-hub/internal/trust"
)

//go:embed admin.html
var adminPage []byte

func mountAdmin(mux *http.ServeMux, srv *server) {
	mux.HandleFunc("GET /admin", func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "/admin/", http.StatusFound)
	})
	mux.HandleFunc("GET /admin/", srv.handleAdminPage)
	mux.HandleFunc("GET /admin/api/overview", srv.withAdmin(srv.handleAdminOverview))
	mux.HandleFunc("GET /admin/api/services", srv.withAdmin(srv.handleAdminServices))
	mux.HandleFunc("GET /admin/api/products", srv.withAdmin(srv.handleAdminProducts))
	mux.HandleFunc("POST /admin/api/publish", srv.withAdmin(srv.handleAdminPublish))
	mux.HandleFunc("POST /admin/api/publish-product", srv.withAdmin(srv.handleAdminPublishProduct))
	mux.HandleFunc("POST /admin/api/rescan", srv.withAdmin(srv.handleAdminRescan))
	mux.HandleFunc("POST /admin/api/resign", srv.withAdmin(srv.handleAdminResign))
	mux.HandleFunc("GET /admin/api/users", srv.withAdmin(srv.handleAdminUsers))
	mux.HandleFunc("POST /admin/api/users", srv.withAdmin(srv.handleAdminCreateUser))
	mux.HandleFunc("POST /admin/api/users/reset", srv.withAdmin(srv.handleAdminResetUser))
	mux.HandleFunc("POST /admin/api/users/disable", srv.withAdmin(srv.handleAdminDisableUser))
	mux.HandleFunc("POST /admin/api/users/delete", srv.withAdmin(srv.handleAdminDeleteUser))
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

type adminAccount struct {
	Username  string    `json:"username"`
	Disabled  bool      `json:"disabled"`
	CreatedAt time.Time `json:"createdAt"`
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
	users, err := s.adminAccounts()
	if err != nil {
		writeAdminErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	active := 0
	for _, u := range users {
		if !u.Disabled {
			active++
		}
	}
	writeJSON(w, map[string]any{
		"anonymous":   s.anonPublish,
		"packages":    len(svcs),
		"products":    len(prods),
		"users":       len(users),
		"usersActive": active,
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

func (s *server) handleAdminResign(w http.ResponseWriter, r *http.Request) {
	res, err := s.ing.ResignAll()
	if err != nil {
		writeAdminErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, res)
}

func (s *server) handleAdminUsers(w http.ResponseWriter, r *http.Request) {
	users, err := s.adminAccounts()
	if err != nil {
		writeAdminErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, users)
}

func (s *server) handleAdminCreateUser(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Username string `json:"username"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&req); err != nil {
		writeAdminErr(w, http.StatusBadRequest, "请求体不是 JSON")
		return
	}
	plain, err := hubstore.CreateAccount(s.db, req.Username)
	if err != nil {
		writeAdminErr(w, accountStatus(err), err.Error())
		return
	}
	writeJSON(w, map[string]any{
		"username":         strings.TrimSpace(req.Username),
		"password":         plain,
		"contentKeyId":     s.keys.ContentKeyID,
		"contentPublicKey": trust.EncodePublicKey(s.keys.ContentPub),
	})
}

func (s *server) handleAdminResetUser(w http.ResponseWriter, r *http.Request) {
	name, ok := readUsername(w, r)
	if !ok {
		return
	}
	plain, err := hubstore.ResetAccountPassword(s.db, name)
	if err != nil {
		writeAdminErr(w, accountStatus(err), err.Error())
		return
	}
	writeJSON(w, map[string]any{
		"username":         name,
		"password":         plain,
		"contentKeyId":     s.keys.ContentKeyID,
		"contentPublicKey": trust.EncodePublicKey(s.keys.ContentPub),
	})
}

func (s *server) handleAdminDisableUser(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Username string `json:"username"`
		Disabled bool   `json:"disabled"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&req); err != nil {
		writeAdminErr(w, http.StatusBadRequest, "请求体不是 JSON")
		return
	}
	if err := hubstore.SetAccountDisabled(s.db, req.Username, req.Disabled); err != nil {
		writeAdminErr(w, accountStatus(err), err.Error())
		return
	}
	writeJSON(w, map[string]any{"username": strings.TrimSpace(req.Username), "disabled": req.Disabled})
}

func (s *server) handleAdminDeleteUser(w http.ResponseWriter, r *http.Request) {
	name, ok := readUsername(w, r)
	if !ok {
		return
	}
	if err := hubstore.DeleteAccount(s.db, name); err != nil {
		writeAdminErr(w, accountStatus(err), err.Error())
		return
	}
	writeJSON(w, map[string]any{"username": name, "deleted": true})
}

func readUsername(w http.ResponseWriter, r *http.Request) (string, bool) {
	var req struct {
		Username string `json:"username"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&req); err != nil {
		writeAdminErr(w, http.StatusBadRequest, "请求体不是 JSON")
		return "", false
	}
	name := strings.TrimSpace(req.Username)
	if name == "" {
		writeAdminErr(w, http.StatusBadRequest, "缺少用户名")
		return "", false
	}
	return name, true
}

func accountStatus(err error) int {
	switch {
	case errors.Is(err, hubstore.ErrBadUsername), errors.Is(err, hubstore.ErrReservedUsername):
		return http.StatusBadRequest
	case errors.Is(err, hubstore.ErrAccountExists):
		return http.StatusConflict
	case errors.Is(err, hubstore.ErrAccountNotFound):
		return http.StatusNotFound
	default:
		return http.StatusInternalServerError
	}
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

func (s *server) adminAccounts() ([]adminAccount, error) {
	list, err := hubstore.ListAccounts(s.db)
	if err != nil {
		return nil, err
	}
	out := make([]adminAccount, 0, len(list))
	for _, a := range list {
		out = append(out, adminAccount{Username: a.Username, Disabled: a.Disabled, CreatedAt: a.CreatedAt})
	}
	return out, nil
}
