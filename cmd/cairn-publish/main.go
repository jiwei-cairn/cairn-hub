// cairn-publish — 签名发布客户端（CI 自动化；平台 Phase 3 的发布流程复用同一协议）。
//
// 用法：
//
//	cairn-publish -hub http://hub:8090 -cert cert.json -key platform.key \
//	              -pkg demo-1.0.0-linux-amd64.cairnpkg
//
// 协议：POST /publish（multipart 字段 file）+ 请求签名头
//
//	X-Cairn-Cert / X-Cairn-Timestamp / X-Cairn-Signature（trust 包）
//
// 签名对象含请求体哈希：multipart 先流式落临时文件（大包不进内存），
// 再对整包字节签名后发送。
package main

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"flag"
	"fmt"
	"io"
	"mime/multipart"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/jiwei-cairn/cairn-pkg/trust"
)

func main() {
	var (
		hub    = flag.String("hub", "", "服务端基址，如 http://hub:8090")
		cert   = flag.String("cert", "", "平台证书 JSON 文件（enrollment 时获得）")
		key    = flag.String("key", "", "平台私钥文件（base64 文本）")
		pkg    = flag.String("pkg", "", ".cairnpkg 包文件")
		genkey = flag.String("genkey", "", "生成平台密钥对：私钥写入该路径（0600），公钥打印到 stdout 后退出")
	)
	flag.Parse()

	// 密钥生成模式：enrollment 第一步（平台本地生成，私钥永不外发）。
	if *genkey != "" {
		pub, priv, err := trust.GenerateKey()
		if err != nil {
			fatal(err)
		}
		if err := os.WriteFile(*genkey, []byte(trust.EncodePrivateKey(priv)), 0o600); err != nil {
			fatal(err)
		}
		fmt.Println(trust.EncodePublicKey(pub))
		fmt.Printf("私钥已写入 %s（妥善保管，绝不外发）；上行公钥用于 enrollment 登记。\n", *genkey)
		return
	}

	if *hub == "" || *cert == "" || *key == "" || *pkg == "" {
		flag.Usage()
		os.Exit(2)
	}
	if err := run(*hub, *cert, *key, *pkg); err != nil {
		fmt.Fprintln(os.Stderr, "发布失败:", err)
		os.Exit(1)
	}
}

func fatal(err error) {
	fmt.Fprintln(os.Stderr, "失败:", err)
	os.Exit(1)
}

func run(hubURL, certPath, keyPath, pkgPath string) error {
	certRaw, err := os.ReadFile(certPath)
	if err != nil {
		return err
	}
	cert, err := trust.ParseCertificate(certRaw)
	if err != nil {
		return fmt.Errorf("证书无效: %w", err)
	}
	keyRaw, err := os.ReadFile(keyPath)
	if err != nil {
		return err
	}
	priv, err := trust.DecodePrivateKey(strings.TrimSpace(string(keyRaw)))
	if err != nil {
		return fmt.Errorf("私钥无效: %w", err)
	}

	// multipart 流式落临时文件，同时计算整包字节哈希。
	tmp, err := os.CreateTemp("", "cpub-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	hasher := sha256.New()
	mw := multipart.NewWriter(io.MultiWriter(tmp, hasher))
	fw, err := mw.CreateFormFile("file", filepath.Base(pkgPath))
	if err != nil {
		return err
	}
	src, err := os.Open(pkgPath)
	if err != nil {
		return err
	}
	if _, err := io.Copy(fw, src); err != nil {
		_ = src.Close()
		return err
	}
	_ = src.Close()
	if err := mw.Close(); err != nil {
		return err
	}
	st, err := tmp.Stat()
	if err != nil {
		return err
	}
	if _, err := tmp.Seek(0, io.SeekStart); err != nil {
		return err
	}

	// 按扩展名路由：.cairnproduct → /publish-product，其余 → /publish。
	// 签名对象与请求 URL 必须使用同一 path。
	endpoint := "/publish"
	if strings.HasSuffix(strings.ToLower(pkgPath), ".cairnproduct") {
		endpoint = "/publish-product"
	}

	ts, sig, err := trust.SignRequestHash(priv, cert.PlatformID, http.MethodPost, endpoint,
		hex.EncodeToString(hasher.Sum(nil)), time.Now())
	if err != nil {
		return err
	}

	req, err := http.NewRequest(http.MethodPost, strings.TrimRight(hubURL, "/")+endpoint, tmp)
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", mw.FormDataContentType())
	req.ContentLength = st.Size()
	req.Header.Set(trust.HeaderCert, base64.StdEncoding.EncodeToString(certRaw))
	req.Header.Set(trust.HeaderTimestamp, ts)
	req.Header.Set(trust.HeaderSignature, sig)

	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	fmt.Printf("HTTP %d\n%s\n", resp.StatusCode, string(body))
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("服务端拒绝（HTTP %d）", resp.StatusCode)
	}
	return nil
}
