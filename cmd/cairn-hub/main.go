// cairn-hub — 发布与市场服务端（Phase 1：认证发布 + 内容签名）。
//
// 通道与信任方向：
//
//	写  POST /publish、/rescan —— 平台身份证书 + 请求签名（trust 包），
//	    功能域约束（scopes）；吊销查注册表，即刻生效。
//	读  GET /cairn/** —— 纯静态托管（原生 Range），设备侧零改动；
//	    落位包经内容签名（F4），services/index.json 附清单签名。
//
// 密钥与注册表落 -data 目录（identity.key / content.key / hub.db），
// 私钥 0600、绝不入 git、绝不经网络发送（§12 硬约束）。
// enrollment / 吊销 / 密钥查看：cmd/cairn-hub-admin。
//
// 用法：
//
//	go run ./cmd/cairn-hub -root ./ota-root -addr :8090 -data ./hub-data
//	（生产必须经 TLS：-tls-cert / -tls-key，或由反向代理终止）
package main

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/jiwei-cairn/cairn-hub/internal/hubstore"
	"github.com/jiwei-cairn/cairn-hub/internal/ingest"
	"github.com/jiwei-cairn/cairn-hub/internal/keys"
	"github.com/jiwei-cairn/cairn-pkg/trust"

	"gorm.io/gorm"
)

// maxUploadBytes 发布请求体上限（multipart 封装 + 包体）。
const maxUploadBytes = 512 << 20

type server struct {
	keys   *keys.Store
	db     *gorm.DB
	ing    *ingest.Ingester
	window time.Duration
	// anonPublish 写入口是否跳过认证（仅业务流程验证期；-anon-publish）。
	anonPublish bool
}

func main() {
	var (
		root    = flag.String("root", "ota-root", "静态托管根目录（结构：{root}/cairn/…）")
		addr    = flag.String("addr", ":8090", "监听地址")
		data    = flag.String("data", "hub-data", "数据目录（密钥 + 身份注册库）")
		tlsCert = flag.String("tls-cert", "", "TLS 证书路径（空 = 明文 HTTP；生产必须 TLS 或反代终止）")
		tlsKey  = flag.String("tls-key", "", "TLS 私钥路径")
		windowS = flag.Int("window", 300, "请求签名防重放窗口（秒）")
		// 显式匿名开关：仅用于业务流程验证（平台发布按钮接入前）。
		// 生产环境禁止开启——写入口无认证等于把升级源交给任何可达网络的人。
		anonPublish = flag.Bool("anon-publish", false, "匿名发布：跳过 /publish、/publish-product、/rescan 认证（仅限流程验证，生产禁止）")
	)
	flag.Parse()

	ks, err := keys.Ensure(*data)
	if err != nil {
		log.Fatalf("密钥初始化失败: %v", err)
	}
	db, err := hubstore.Open(filepath.Join(*data, "hub.db"))
	if err != nil {
		log.Fatalf("注册库打开失败: %v", err)
	}
	cairnDir := filepath.Join(*root, "cairn")
	if err := ensureLayout(cairnDir); err != nil {
		log.Fatalf("目录初始化失败: %v", err)
	}

	srv := &server{
		keys: ks, db: db,
		ing: &ingest.Ingester{
			CairnDir: cairnDir, ContentPriv: ks.ContentPriv, ContentKeyID: ks.ContentKeyID,
		},
		window:      time.Duration(*windowS) * time.Second,
		anonPublish: *anonPublish,
	}

	// 启动重扫（尽力而为：目录有坏包不阻断启动）。
	if res, err := srv.ing.Reindex(); err != nil {
		log.Printf("启动重扫失败: %v", err)
	} else {
		log.Printf("启动重扫完成：%d 个服务包、%d 个产品纳入清单，跳过 %d 个不合规条目",
			res.Packages, res.Products, res.Skipped)
	}

	mux := http.NewServeMux()
	mux.HandleFunc("/healthz", srv.handleHealthz)
	// 写入口：默认认证；-anon-publish 供业务流程验证跳过（显式开关 + 启动告警）。
	if *anonPublish {
		log.Printf("⚠ 匿名发布已开启（/publish、/publish-product、/rescan 无认证）——仅限流程验证，生产环境禁止")
		mux.HandleFunc("/publish", srv.handlePublish)
		mux.HandleFunc("/publish-product", srv.handlePublishProduct)
		mux.HandleFunc("/rescan", srv.handleRescan)
	} else {
		mux.HandleFunc("/publish", srv.requireAuth(trust.ScopePublishPackage, srv.handlePublish))
		mux.HandleFunc("/publish-product", srv.requireAuth(trust.ScopePublishSuite, srv.handlePublishProduct))
		mux.HandleFunc("/rescan", srv.requireAuth(trust.ScopePublishPackage, srv.handleRescan))
	}
	mux.Handle("/cairn/", http.StripPrefix("/cairn/", http.FileServer(http.Dir(cairnDir))))
	mux.HandleFunc("/", handleHelp)

	handler := withFaultInjection(cairnDir, mux)

	// 端口预绑定：失败时给出可操作的占用诊断（go run 孤儿实例是常见元凶）。
	ln, listenErr := net.Listen("tcp", *addr)
	if listenErr != nil {
		log.Fatalf("端口 %s 监听失败：%v\n"+
			"  多为上次运行的残留实例占用。定位并结束它：\n"+
			"    netstat -ano | findstr %s\n"+
			"    taskkill /PID <上面查到的PID> /F\n", *addr, listenErr, *addr)
	}

	httpSrv := &http.Server{Handler: handler}
	// 启动自检：把「跑的是哪个二进制」写进日志。曾出现 cairn-hub.exe 实为
	// Phase 0 种子版（纯文本 /publish、无 /healthz）却难以察觉的情况——
	// 直接在首行打印协议版本与端点能力，对不上就是跑错文件。
	log.Printf("cairn-hub 启动：apiVersion=%d 端点=/publish,/publish-product,/rescan 匿名发布=%v",
		serverAPIVersion, srv.anonPublish)
	go func() {
		log.Printf("cairn-hub 监听 %s （root=%s data=%s tls=%v）",
			*addr, cairnDir, *data, *tlsCert != "")
		log.Printf("设备端配置：设置 → 远程升级 → 服务器地址 http://<本机IP>%s", *addr)
		var err error
		if *tlsCert != "" {
			err = httpSrv.ServeTLS(ln, *tlsCert, *tlsKey)
		} else {
			err = httpSrv.Serve(ln)
		}
		if err != nil && !errors.Is(err, http.ErrServerClosed) {
			log.Fatal(err)
		}
	}()

	// 优雅关闭：Ctrl+C / SIGTERM → 排空在途请求（最多 3s）→ 释放端口退出。
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	<-ctx.Done()
	log.Printf("收到停止信号，正在关闭（等待在途请求，最多 3s）…")
	sctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	_ = httpSrv.Shutdown(sctx)
	log.Printf("已退出，端口 %s 已释放", *addr)
}

// ensureLayout 建目录骨架。
func ensureLayout(cairnDir string) error {
	for _, d := range []string{
		filepath.Join(cairnDir, "services"),
		filepath.Join(cairnDir, "products"),
	} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			return err
		}
	}
	return nil
}

// healthInfo GET /healthz 的响应：存活 + 服务端能力声明。
//
// 为什么要有能力声明：平台侧无法从端口判断对端是哪个版本的 hub——
// Phase 0 的种子版 /publish 返回纯文本，Phase 1 起返回 {code,data} 信封；
// 客户端连到旧二进制时只会得到「响应解析失败: invalid character 'p'」这类
// 无从下手的信息。把 api 版本与端点清单明示出来，客户端可提前给出
// 「对端版本过旧，请重新构建」的可操作提示。
type healthInfo struct {
	Status     string   `json:"status"`
	Time       string   `json:"time"`
	Server     string   `json:"server"`     // 固定 "cairn-hub"
	APIVersion int      `json:"apiVersion"` // 发布协议版本：1 = JSON 信封（Phase 1+）
	Endpoints  []string `json:"endpoints"`  // 已装配的写入口（含匿名状态）
	Anonymous  bool     `json:"anonymous"`  // 写入口是否处于匿名模式（仅验证期）
	// 内容公钥（TOFU 支持）：设备侧信任列表为空时动态获取，免编译即可验签。
	ContentKeyID     string `json:"contentKeyId"`
	ContentPublicKey string `json:"contentPublicKey"` // base64(ed25519)
}

// serverAPIVersion 当前发布协议版本。客户端据此判定对端是否可解析。
const serverAPIVersion = 1

func (s *server) handleHealthz(w http.ResponseWriter, r *http.Request) {
	eps := []string{"/publish", "/publish-product", "/rescan"}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(healthInfo{
		Status: "ok", Time: time.Now().Format(time.RFC3339),
		Server: "cairn-hub", APIVersion: serverAPIVersion,
		Endpoints: eps, Anonymous: s.anonPublish,
		// 内容公钥（TOFU 支持用）：设备侧信任列表为空时动态获取，免编译即可验签。
		ContentKeyID: s.keys.ContentKeyID, ContentPublicKey: trust.EncodePublicKey(s.keys.ContentPub),
	})
}

func handleHelp(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path != "/" {
		http.NotFound(w, r)
		return
	}
	fmt.Fprintf(w, `cairn-hub
  GET  /healthz            存活探针
  GET  /cairn/**           静态托管（Range 支持，设备 OTA 拉取）
  POST /publish            认证发布 .cairnpkg（X-Cairn-* 签名头）
  POST /publish-product    认证发布 .cairnproduct（scope: publish-suite）
  POST /rescan             认证重扫
  故障注入（开发验证，附加在任意 /cairn 请求上）:
       ?fault=bad-hash|corrupt|slow|500
`)
}

/* ═══════════════════ 认证中间件 ═══════════════════ */

// requireAuth 认证链：证书头解码 → 根签名+有效期 → 吊销（注册表）→
// 功能域（scopes）→ 请求签名（时间窗 + 请求体哈希）。
//
// 请求体流式落临时文件并同时计算哈希（大包不进内存）；验签通过后把
// body 重指向该文件，下游照常解析 multipart。临时文件在请求结束后回收。
func (s *server) requireAuth(scope string, next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		unauthorized := func(format string, args ...any) {
			http.Error(w, fmt.Sprintf(format, args...), http.StatusUnauthorized)
		}

		certRaw, err := base64.StdEncoding.DecodeString(r.Header.Get(trust.HeaderCert))
		if err != nil || len(certRaw) == 0 {
			unauthorized("缺少或损坏的证书头 %s", trust.HeaderCert)
			return
		}
		cert, err := trust.ParseCertificate(certRaw)
		if err != nil {
			unauthorized("%v", err)
			return
		}
		if err := cert.Verify(s.keys.IdentityPub, time.Now()); err != nil {
			unauthorized("证书无效: %v", err)
			return
		}
		if hubstore.IsRevoked(s.db, cert.PlatformID) {
			http.Error(w, "平台身份已吊销: "+cert.PlatformID, http.StatusForbidden)
			return
		}
		if !cert.HasScope(scope) {
			http.Error(w, "缺少功能域 "+scope, http.StatusForbidden)
			return
		}

		// 请求体：流式落盘 + 哈希。
		r.Body = http.MaxBytesReader(w, r.Body, maxUploadBytes)
		tmp, err := os.CreateTemp("", "hubreq-*")
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		defer func() { _ = tmp.Close(); _ = os.Remove(tmp.Name()) }()
		hasher := sha256.New()
		n, err := io.Copy(io.MultiWriter(tmp, hasher), r.Body)
		if err != nil {
			http.Error(w, "请求体读取失败（上限 512MB）: "+err.Error(), http.StatusRequestEntityTooLarge)
			return
		}
		if err := trust.VerifyRequestHash(cert, r.Method, r.URL.Path,
			hex.EncodeToString(hasher.Sum(nil)),
			r.Header.Get(trust.HeaderTimestamp), r.Header.Get(trust.HeaderSignature),
			time.Now(), s.window); err != nil {
			unauthorized("请求签名无效: %v", err)
			return
		}

		// 验签通过：body 重指向临时文件，下游照常消费。
		if _, err := tmp.Seek(0, io.SeekStart); err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		r.Body = tmp
		r.ContentLength = n
		next(w, r)
	}
}

/* ═══════════════════ 处理器 ═══════════════════ */

// saveUpload 解析 multipart（字段 file，按后缀校验）并暂存到临时文件。
// 返回临时文件路径；调用方负责 os.Remove。
func saveUpload(w http.ResponseWriter, r *http.Request, wantSuffix string) (string, error) {
	if err := r.ParseMultipartForm(64 << 20); err != nil {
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

// handlePublish 认证发布服务包（scope: publish-package）。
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

// handlePublishProduct 认证发布产品套件（scope: publish-suite）。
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

// handleRescan 认证重扫。
func (s *server) handleRescan(w http.ResponseWriter, r *http.Request) {
	res, err := s.ing.Reindex()
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	writeJSON(w, res)
}

// writeJSON 统一成功封装：{code:0, data}（与生态 REST 风格一致）。
func writeJSON(w http.ResponseWriter, data any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	_ = json.NewEncoder(w).Encode(map[string]any{"code": 0, "data": data})
}

/* ═══════════════════ 故障注入（开发验证，自 devserver 迁入） ═══════════════════ */

// withFaultInjection 对 /cairn 请求按 ?fault= 参数注入故障：
//
//	bad-hash  services/index.json 中的 sha256 被改写（验证下载后哈希校验）
//	corrupt   包响应截断一半（验证完整性校验与重试）
//	slow      限速 ~10KB/s（验证超时）
//	500       直接 500
func withFaultInjection(cairnDir string, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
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
				injectBadHash(cairnDir, w, r)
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

// injectBadHash 返回 sha256 被改写的清单。
func injectBadHash(cairnDir string, w http.ResponseWriter, r *http.Request) {
	f, err := os.Open(filepath.Join(cairnDir, "services", "index.json"))
	if err != nil {
		http.Error(w, err.Error(), http.StatusNotFound)
		return
	}
	defer f.Close()
	data, _ := io.ReadAll(f)
	var idx map[string]any
	if json.Unmarshal(data, &idx) != nil {
		http.Error(w, "index parse failed", http.StatusInternalServerError)
		return
	}
	if pkgs, ok := idx["packages"].([]any); ok {
		for _, p := range pkgs {
			if m, ok := p.(map[string]any); ok {
				m["sha256"] = strings.Repeat("0", 64) // 全零：必与真实值不符
			}
		}
	}
	out, _ := json.MarshalIndent(idx, "", "  ")
	w.Header().Set("Content-Type", "application/json")
	_, _ = w.Write(out)
}

// injectCorrupt 返回截断一半的包体。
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
	st, _ := f.Stat()
	half := st.Size() / 2
	w.Header().Set("Content-Type", "application/zip")
	w.Header().Set("Content-Length", fmt.Sprintf("%d", half)) // 谎报一半长度
	_, _ = io.CopyN(w, f, half)
}

// slowWriter 限速写入器（~10KB/s）。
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
		time.Sleep(400 * time.Millisecond) // 4KB/0.4s = 10KB/s
		p = p[chunk:]
	}
	return total, nil
}
