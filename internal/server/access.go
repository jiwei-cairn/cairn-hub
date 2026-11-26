package server

import (
	"encoding/base64"
	"errors"
	"net/http"
	"time"

	"github.com/jiwei-cairn/cairn-hub/internal/hubstore"
	"github.com/jiwei-cairn/cairn-pkg/trust"
)

type accessError struct {
	status int
	msg    string
}

func (e *accessError) Error() string { return e.msg }

// checkAccess 校验 X-Cairn-Cert：本枢纽签名、在有效期内、未吊销、且是当前签发的那一张。
func (s *server) checkAccess(r *http.Request) error {
	raw, err := base64.StdEncoding.DecodeString(r.Header.Get(trust.HeaderCert))
	if err != nil || len(raw) == 0 {
		return &accessError{http.StatusUnauthorized, "缺少或损坏的证书头 " + trust.HeaderCert}
	}
	cert, err := trust.ParseAccessCert(raw)
	if err != nil {
		return &accessError{http.StatusUnauthorized, err.Error()}
	}
	if err := cert.Verify(s.keys.IdentityPub, time.Now()); err != nil {
		return &accessError{http.StatusUnauthorized, "证书无效: " + err.Error()}
	}
	if err := hubstore.CertCurrent(s.db, cert.PlatformID, cert.ID); err != nil {
		return &accessError{http.StatusForbidden, err.Error()}
	}
	return nil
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
		http.Error(w, ae.msg, ae.status)
		return
	}
	http.Error(w, err.Error(), http.StatusUnauthorized)
}
