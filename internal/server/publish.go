package server

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"

	"github.com/jiwei-cairn/cairn-hub/internal/ingest"
)

// maxUploadBytes 发布请求体上限（multipart 封装 + 包体）。
const maxUploadBytes = 512 << 20

// saveUpload 解析 multipart（字段 file，按后缀校验）并暂存到临时文件。
// 返回临时文件路径；调用方负责 os.Remove。
func saveUpload(w http.ResponseWriter, r *http.Request, wantSuffix string) (string, error) {
	r.Body = http.MaxBytesReader(w, r.Body, maxUploadBytes)
	if err := r.ParseMultipartForm(32 << 20); err != nil {
		var maxErr *http.MaxBytesError
		if errors.As(err, &maxErr) {
			return "", fmt.Errorf("上传超过 %dMB 上限", maxUploadBytes>>20)
		}
		return "", fmt.Errorf("上传解析失败: %w", err)
	}
	files := r.MultipartForm.File["file"]
	if len(files) == 0 {
		return "", errors.New("缺少 file 字段")
	}
	fh := files[0]
	if !strings.HasSuffix(strings.ToLower(fh.Filename), wantSuffix) {
		return "", fmt.Errorf("仅接受 %s 包", wantSuffix)
	}
	src, err := fh.Open()
	if err != nil {
		return "", err
	}
	defer src.Close()
	tmp, err := os.CreateTemp("", "hubpub-*")
	if err != nil {
		return "", err
	}
	if _, err := io.Copy(tmp, src); err != nil {
		_ = tmp.Close()
		_ = os.Remove(tmp.Name())
		return "", fmt.Errorf("暂存失败: %w", err)
	}
	if err := tmp.Close(); err != nil {
		_ = os.Remove(tmp.Name())
		return "", err
	}
	return tmp.Name(), nil
}

func (s *server) handlePublish(w http.ResponseWriter, r *http.Request) {
	path, err := saveUpload(w, r, ".cairnpkg")
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	defer os.Remove(path)
	res, err := s.ing.Publish(path)
	if err != nil {
		if errors.Is(err, ingest.ErrConflict) {
			http.Error(w, err.Error(), http.StatusConflict)
			return
		}
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	writeJSON(w, res)
}

func (s *server) handlePublishProduct(w http.ResponseWriter, r *http.Request) {
	path, err := saveUpload(w, r, ".cairnproduct")
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	defer os.Remove(path)
	res, err := s.ing.PublishProduct(path)
	if err != nil {
		if errors.Is(err, ingest.ErrConflict) || errors.Is(err, ingest.ErrBrokenRefs) {
			http.Error(w, err.Error(), http.StatusConflict)
			return
		}
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	writeJSON(w, res)
}

func (s *server) handleRescan(w http.ResponseWriter, r *http.Request) {
	res, err := s.ing.Reindex()
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	writeJSON(w, res)
}

// writeJSON 统一成功封装：{code:0, data}。
func writeJSON(w http.ResponseWriter, data any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	_ = json.NewEncoder(w).Encode(map[string]any{"code": 0, "data": data})
}
