package server

import (
	"errors"
	"net/http"

	"github.com/jiwei-cairn/cairn-hub/internal/hubstore"
)

type accessError struct {
	status int
	msg    string
}

func (e *accessError) Error() string { return e.msg }

// checkAccess 校验业务账户的 HTTP Basic 认证。管理页口令不能走这条通道。
func (s *server) checkAccess(r *http.Request) error {
	user, pass, ok := r.BasicAuth()
	if !ok || user == "" {
		return &accessError{http.StatusUnauthorized, "需要业务账户"}
	}
	err := hubstore.Authenticate(s.db, user, pass)
	if err == nil {
		return nil
	}
	if errors.Is(err, hubstore.ErrAccountDisabled) {
		return &accessError{http.StatusForbidden, err.Error()}
	}
	if errors.Is(err, hubstore.ErrAccountUnknown) {
		return &accessError{http.StatusUnauthorized, err.Error()}
	}
	return &accessError{http.StatusInternalServerError, "账户校验失败"}
}

func (s *server) withAccess(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if err := s.checkAccess(r); err != nil {
			writeAccessErr(w, err)
			return
		}
		next(w, r)
	}
}

func (s *server) withAccessHandler(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if err := s.checkAccess(r); err != nil {
			writeAccessErr(w, err)
			return
		}
		next.ServeHTTP(w, r)
	})
}

func writeAccessErr(w http.ResponseWriter, err error) {
	var ae *accessError
	if errors.As(err, &ae) {
		if ae.status == http.StatusUnauthorized {
			w.Header().Set("WWW-Authenticate", `Basic realm="cairn-hub"`)
		}
		http.Error(w, ae.msg, ae.status)
		return
	}
	w.Header().Set("WWW-Authenticate", `Basic realm="cairn-hub"`)
	http.Error(w, err.Error(), http.StatusUnauthorized)
}
