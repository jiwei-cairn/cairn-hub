// Package server 是 cairn-hub 的 HTTP 服务。
//
// 通道与信任方向：
//
//	写  POST /publish、/publish-product、/rescan —— 业务账户（HTTP Basic）。
//	升级 GET /cairn/** —— 同一业务账户。静态文件，原生 Range。
//	市场 GET /v1/market/** —— 公开，不校验账户。
//	管理 /admin/ —— 管理口令。每次启动更换。只有管理员能打开管理页。
//
// 内容签名密钥落数据目录（content.key，0600），私钥绝不入 git、绝不经网络发送。
package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"time"

	"github.com/jiwei-cairn/cairn-hub/internal/admintoken"
	"github.com/jiwei-cairn/cairn-hub/internal/hubstore"
	"github.com/jiwei-cairn/cairn-hub/internal/ingest"
	"github.com/jiwei-cairn/cairn-hub/internal/keys"
	"github.com/jiwei-cairn/cairn-hub/internal/trust"

	"gorm.io/gorm"
)

// APIVersion 当前发布协议版本。客户端据此判定对端是否可解析。
const APIVersion = 1

// Config 启动参数。空字符串由调用方填好默认值。
type Config struct {
	Root        string
	Addr        string
	Data        string
	TLSCert     string
	TLSKey      string
	AnonPublish bool
	AdminToken  string
	Faults      bool
}

type server struct {
	keys *keys.Store
	db   *gorm.DB
	ing  *ingest.Ingester
	// anonPublish 写入口是否跳过认证（仅业务流程验证期）。
	anonPublish bool
	adminToken  string
}

// Run 初始化密钥与注册库，监听至收到停止信号。
func Run(cfg Config) error {
	adminPass, adminCreated, err := admintoken.Ensure(cfg.Data, cfg.AdminToken)
	if err != nil {
		return fmt.Errorf("管理口令初始化失败: %w", err)
	}
	ks, err := keys.Ensure(cfg.Data)
	if err != nil {
		return fmt.Errorf("密钥初始化失败: %w", err)
	}
	db, err := hubstore.Open(filepath.Join(cfg.Data, "hub.db"))
	if err != nil {
		return fmt.Errorf("注册库打开失败: %w", err)
	}
	cairnDir := filepath.Join(cfg.Root, "cairn")
	if err := ensureLayout(cairnDir); err != nil {
		return fmt.Errorf("目录初始化失败: %w", err)
	}

	srv := &server{
		keys: ks, db: db,
		ing: &ingest.Ingester{
			CairnDir: cairnDir, ContentPriv: ks.ContentPriv, ContentKeyID: ks.ContentKeyID,
		},
		anonPublish: cfg.AnonPublish,
		adminToken:  adminPass,
	}

	if res, err := srv.ing.Reindex(); err != nil {
		log.Printf("启动重扫失败: %v", err)
	} else {
		log.Printf("启动重扫完成：%d 个服务包、%d 个产品纳入清单，跳过 %d 个不合规条目",
			res.Packages, res.Products, res.Skipped)
	}

	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", srv.handleHealthz)
	cairnFiles := http.StripPrefix("/cairn/", http.FileServer(http.Dir(cairnDir)))
	if cfg.AnonPublish {
		mux.Handle("GET /cairn/", cairnFiles)
	} else {
		mux.Handle("GET /cairn/", srv.withAccessHandler(cairnFiles))
	}
	mountPublish(mux, srv, cfg.AnonPublish)
	mountAdmin(mux, srv)
	mux.HandleFunc("GET /{$}", handleHelp)

	var handler http.Handler = mux
	if cfg.Faults {
		log.Printf("⚠ 故障注入已开启（/cairn?fault=bad-hash|corrupt|slow|500）——仅限开发验证")
		var gate func(*http.Request) error
		if !cfg.AnonPublish {
			gate = srv.checkAccess
		}
		handler = withFaultInjection(cairnDir, mux, gate)
	}

	ln, err := net.Listen("tcp", cfg.Addr)
	if err != nil {
		return fmt.Errorf("端口 %s 监听失败：%w\n  多为上次运行的残留实例占用。定位并结束它：\n    %s",
			cfg.Addr, err, listenHint(cfg.Addr))
	}

	httpSrv := &http.Server{
		Handler:           handler,
		ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout:       2 * time.Minute,
	}
	log.Printf("cairn-hub 启动：apiVersion=%d 端点=/publish,/publish-product,/rescan,/admin 匿名发布=%v 故障注入=%v",
		APIVersion, srv.anonPublish, cfg.Faults)
	if adminCreated {
		log.Printf("管理口令已写入 %s", admintoken.Path(cfg.Data))
		log.Printf("管理口令（本次启动）: %s", adminPass)
	}

	errCh := make(chan error, 1)
	go func() {
		log.Printf("cairn-hub 监听 %s （root=%s data=%s tls=%v）",
			cfg.Addr, cairnDir, cfg.Data, cfg.TLSCert != "")
		host := cfg.Addr
		if strings.HasPrefix(host, ":") {
			host = "127.0.0.1" + host
		}
		log.Printf("管理页 http://%s/admin/", host)
		log.Printf("设备端配置：设置 → 远程升级 → 服务器地址 http://<本机IP>%s", cfg.Addr)
		var serveErr error
		if cfg.TLSCert != "" {
			serveErr = httpSrv.ServeTLS(ln, cfg.TLSCert, cfg.TLSKey)
		} else {
			serveErr = httpSrv.Serve(ln)
		}
		if serveErr != nil && !errors.Is(serveErr, http.ErrServerClosed) {
			errCh <- serveErr
			return
		}
		errCh <- nil
	}()

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	select {
	case err := <-errCh:
		return err
	case <-ctx.Done():
		log.Printf("收到停止信号，正在关闭（等待在途请求，最多 3s）…")
		sctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		_ = httpSrv.Shutdown(sctx)
		log.Printf("已退出，端口 %s 已释放", cfg.Addr)
		return nil
	}
}

func mountPublish(mux *http.ServeMux, srv *server, anon bool) {
	market := http.StripPrefix("/v1/market/", http.FileServer(http.Dir(srv.ing.CairnDir)))
	mux.Handle("GET /v1/market/", market)
	if anon {
		log.Printf("⚠ 匿名模式已开启（/publish、/publish-product、/rescan、/cairn 不校验业务账户）——仅限流程验证，生产环境禁止")
		mux.HandleFunc("POST /publish", srv.handlePublish)
		mux.HandleFunc("POST /publish-product", srv.handlePublishProduct)
		mux.HandleFunc("POST /rescan", srv.handleRescan)
		return
	}
	mux.HandleFunc("POST /publish", srv.withAccess(srv.handlePublish))
	mux.HandleFunc("POST /publish-product", srv.withAccess(srv.handlePublishProduct))
	mux.HandleFunc("POST /rescan", srv.withAccess(srv.handleRescan))
}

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

func listenHint(addr string) string {
	port := addr
	if i := strings.LastIndex(addr, ":"); i >= 0 {
		port = addr[i+1:]
	}
	if runtime.GOOS == "windows" {
		return "netstat -ano | findstr :" + port + " ，然后 taskkill /PID <pid> /F"
	}
	return "ss -ltnp | grep :" + port
}

// healthInfo GET /healthz 的响应：存活 + 服务端能力声明。
type healthInfo struct {
	Status           string   `json:"status"`
	Time             string   `json:"time"`
	Server           string   `json:"server"`
	APIVersion       int      `json:"apiVersion"`
	Endpoints        []string `json:"endpoints"`
	Anonymous        bool     `json:"anonymous"`
	ContentKeyID     string   `json:"contentKeyId"`
	ContentPublicKey string   `json:"contentPublicKey"`
}

func (s *server) handleHealthz(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(healthInfo{
		Status: "ok", Time: time.Now().Format(time.RFC3339),
		Server: "cairn-hub", APIVersion: APIVersion,
		Endpoints:        []string{"/publish", "/publish-product", "/rescan"},
		Anonymous:        s.anonPublish,
		ContentKeyID:     s.keys.ContentKeyID,
		ContentPublicKey: trust.EncodePublicKey(s.keys.ContentPub),
	})
}

func handleHelp(w http.ResponseWriter, r *http.Request) {
	fmt.Fprintf(w, `cairn-hub
  GET  /healthz            存活探针
  GET  /cairn/**           升级清单与包（业务账户，Range 支持）
  GET  /admin/             管理页（仅管理员口令）
  POST /publish            平台发布 .cairnpkg（业务账户）
  POST /publish-product    平台发布 .cairnproduct（业务账户）
  POST /rescan             平台重扫（业务账户）
  GET  /v1/market/**       市场清单与包下载（公开）
  故障注入需启动时加 -faults，附加在 /cairn 请求上：
       ?fault=bad-hash|corrupt|slow|500
`)
}
