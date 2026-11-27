package server

import (
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// withFaultInjection 对 /cairn 请求按 ?fault= 参数注入故障。仅 hub.yaml 的 faults 为 true 时挂上。
//
//	bad-hash  services/index.json 中的 sha256 被改写（验证下载后哈希校验）
//	corrupt   包响应截断一半（验证完整性校验与重试）
//	slow      限速 ~10KB/s（验证超时）
//	500       直接 500
func withFaultInjection(cairnDir string, next http.Handler, gate func(*http.Request) error) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if gate != nil && strings.HasPrefix(r.URL.Path, "/cairn/") {
			if err := gate(r); err != nil {
				writeAccessErr(w, err)
				return
			}
		}
		fault := r.URL.Query().Get("fault")
		if fault == "" || !strings.HasPrefix(r.URL.Path, "/cairn/") {
			next.ServeHTTP(w, r)
			return
		}
		log.Printf("[fault] %s %s", fault, r.URL.Path)
		switch fault {
		case "500":
			http.Error(w, "injected 500", http.StatusInternalServerError)
		case "slow":
			next.ServeHTTP(&slowWriter{w}, r)
		case "bad-hash":
			if strings.HasSuffix(r.URL.Path, "/services/index.json") {
				injectBadHash(cairnDir, w)
				return
			}
			next.ServeHTTP(w, r)
		case "corrupt":
			if strings.HasSuffix(r.URL.Path, ".cairnpkg") {
				injectCorrupt(cairnDir, w, r)
				return
			}
			next.ServeHTTP(w, r)
		default:
			next.ServeHTTP(w, r)
		}
	})
}

func injectBadHash(cairnDir string, w http.ResponseWriter) {
	data, err := os.ReadFile(filepath.Join(cairnDir, "services", "index.json"))
	if err != nil {
		http.Error(w, err.Error(), http.StatusNotFound)
		return
	}
	var idx map[string]any
	if json.Unmarshal(data, &idx) != nil {
		http.Error(w, "index parse failed", http.StatusInternalServerError)
		return
	}
	if pkgs, ok := idx["packages"].([]any); ok {
		for _, p := range pkgs {
			if m, ok := p.(map[string]any); ok {
				m["sha256"] = strings.Repeat("0", 64)
			}
		}
	}
	out, err := json.MarshalIndent(idx, "", "  ")
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_, _ = w.Write(out)
}

func injectCorrupt(cairnDir string, w http.ResponseWriter, r *http.Request) {
	rel := strings.TrimPrefix(r.URL.Path, "/cairn/")
	full := filepath.Clean(filepath.Join(cairnDir, rel))
	if rp, err := filepath.Rel(cairnDir, full); err != nil || rp == ".." || strings.HasPrefix(rp, ".."+string(filepath.Separator)) {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	f, err := os.Open(full)
	if err != nil {
		http.Error(w, err.Error(), http.StatusNotFound)
		return
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	half := st.Size() / 2
	w.Header().Set("Content-Type", "application/zip")
	w.Header().Set("Content-Length", fmt.Sprintf("%d", half))
	_, _ = io.CopyN(w, f, half)
}

// slowWriter 限速写入器（约 10KB/s）。
type slowWriter struct {
	http.ResponseWriter
}

func (s *slowWriter) Write(p []byte) (int, error) {
	total := 0
	for len(p) > 0 {
		chunk := 4 * 1024
		if len(p) < chunk {
			chunk = len(p)
		}
		n, err := s.ResponseWriter.Write(p[:chunk])
		total += n
		if err != nil {
			return total, err
		}
		if f, ok := s.ResponseWriter.(http.Flusher); ok {
			f.Flush()
		}
		time.Sleep(400 * time.Millisecond)
		p = p[chunk:]
	}
	return total, nil
}
