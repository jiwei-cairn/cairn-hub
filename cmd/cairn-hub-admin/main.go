// cairn-hub-admin — 服务端管理：密钥初始化 / 平台登记（enrollment）/ 吊销 / 列表。
//
// 用法（-data 与服务端一致）：
//
//	cairn-hub-admin -data ./hub-data init
//	cairn-hub-admin -data ./hub-data enroll -name site-01 -scopes publish-package,market -pubkey @platform.pub
//	cairn-hub-admin -data ./hub-data revoke -name site-01
//	cairn-hub-admin -data ./hub-data list
//
// enrollment 流程（决策 #3：平台本地生成密钥对，仅登记公钥——私钥永不过网络）：
//
//	平台侧生成 ed25519 密钥对 → 导出公钥（base64 文件）→ 管理员登记 →
//	证书 JSON 交回平台导入（Phase 3 平台设置页；当前可先走文件）。
//	证书含功能域（scopes）与有效期（默认 1 年，决策 #4）。
package main

import (
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/jiwei-cairn/cairn-hub/internal/hubstore"
	"github.com/jiwei-cairn/cairn-hub/internal/keys"
	"github.com/jiwei-cairn/cairn-pkg/trust"
)

func main() {
	data := flag.String("data", "hub-data", "数据目录（与服务端一致）")
	flag.Parse()
	if flag.NArg() < 1 {
		usage()
		os.Exit(2)
	}
	var err error
	switch flag.Arg(0) {
	case "init":
		err = cmdInit(*data)
	case "enroll":
		err = cmdEnroll(*data, flag.Args()[1:])
	case "revoke":
		err = cmdRevoke(*data, flag.Args()[1:])
	case "list":
		err = cmdList(*data)
	default:
		usage()
		os.Exit(2)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "失败:", err)
		os.Exit(1)
	}
}

func usage() {
	fmt.Fprintln(os.Stderr, `用法: cairn-hub-admin -data <dir> <command>
命令:
  init     初始化密钥与注册库，打印公钥信息（内容公钥需编译进设备侧信任列表）
  enroll   -name <id> -pubkey <b64|@文件> [-scopes a,b] [-days 365] [-out cert.json]
  revoke   -name <id>
  list`)
}

func cmdInit(data string) error {
	ks, err := keys.Ensure(data)
	if err != nil {
		return err
	}
	if _, err := hubstore.Open(filepath.Join(data, "hub.db")); err != nil {
		return err
	}
	fmt.Printf("数据目录: %s\n", data)
	fmt.Printf("身份根密钥   keyId=%s\n  公钥: %s\n", ks.IdentityKeyID, trust.EncodePublicKey(ks.IdentityPub))
	fmt.Printf("内容签名密钥 keyId=%s\n  公钥: %s\n", ks.ContentKeyID, trust.EncodePublicKey(ks.ContentPub))
	fmt.Println("\n→ 内容公钥与 keyId 需编译进设备侧信任列表（cairn-platform internal/api/trustlist.go）后重新构建。")
	return nil
}

func cmdEnroll(data string, args []string) error {
	fs := flag.NewFlagSet("enroll", flag.ExitOnError)
	name := fs.String("name", "", "平台标识（必填）")
	scopes := fs.String("scopes", "publish-package,market", "功能域（逗号分隔：publish-package|publish-suite|market）")
	pubkey := fs.String("pubkey", "", "平台公钥：base64 字符串或 @文件路径（必填）")
	days := fs.Int("days", 365, "证书有效期（天）")
	out := fs.String("out", "", "证书输出路径（缺省打印 stdout）")
	_ = fs.Parse(args)

	if *name == "" || *pubkey == "" {
		return fmt.Errorf("-name 与 -pubkey 必填")
	}
	pubSpec := strings.TrimSpace(*pubkey)
	if strings.HasPrefix(pubSpec, "@") {
		raw, err := os.ReadFile(strings.TrimPrefix(pubSpec, "@"))
		if err != nil {
			return err
		}
		pubSpec = strings.TrimSpace(string(raw))
	}
	pub, err := trust.DecodePublicKey(pubSpec)
	if err != nil {
		return fmt.Errorf("公钥无效: %w", err)
	}

	ks, err := keys.Ensure(data)
	if err != nil {
		return err
	}
	db, err := hubstore.Open(filepath.Join(data, "hub.db"))
	if err != nil {
		return err
	}
	scopeList := normalizeScopes(*scopes)
	now := time.Now()
	cert, err := trust.IssueCertificate(ks.IdentityPriv, ks.IdentityKeyID, *name, pub,
		scopeList, now, now.Add(time.Duration(*days)*24*time.Hour))
	if err != nil {
		return err
	}
	certRaw, err := cert.Marshal()
	if err != nil {
		return err
	}
	if err := hubstore.Enroll(db, hubstore.Platform{
		PlatformID: *name, PublicKey: pubSpec,
		Scopes: strings.Join(scopeList, ","), CertJSON: string(certRaw),
		IssuedAt: now, ExpiresAt: cert.ExpiresAt,
	}); err != nil {
		return err
	}
	if *out != "" {
		if err := os.WriteFile(*out, certRaw, 0o600); err != nil {
			return err
		}
		fmt.Printf("已登记 %s（scopes: %s），证书写入 %s\n", *name, strings.Join(scopeList, ","), *out)
	} else {
		fmt.Println(string(certRaw))
	}
	return nil
}

// normalizeScopes 功能域归一：去空白、去重、保序。
func normalizeScopes(s string) []string {
	seen := map[string]bool{}
	var out []string
	for _, part := range strings.Split(s, ",") {
		p := strings.TrimSpace(part)
		if p == "" || seen[p] {
			continue
		}
		seen[p] = true
		out = append(out, p)
	}
	return out
}

func cmdRevoke(data string, args []string) error {
	fs := flag.NewFlagSet("revoke", flag.ExitOnError)
	name := fs.String("name", "", "平台标识（必填）")
	_ = fs.Parse(args)
	if *name == "" {
		return fmt.Errorf("-name 必填")
	}
	db, err := hubstore.Open(filepath.Join(data, "hub.db"))
	if err != nil {
		return err
	}
	ok, err := hubstore.Revoke(db, *name)
	if err != nil {
		return err
	}
	if !ok {
		return fmt.Errorf("未找到处于有效态的平台 %s", *name)
	}
	fmt.Printf("已吊销 %s（服务端即刻生效）\n", *name)
	return nil
}

func cmdList(data string) error {
	db, err := hubstore.Open(filepath.Join(data, "hub.db"))
	if err != nil {
		return err
	}
	list, err := hubstore.List(db)
	if err != nil {
		return err
	}
	if len(list) == 0 {
		fmt.Println("（无已登记平台）")
		return nil
	}
	for _, p := range list {
		state := "有效"
		if p.Revoked {
			state = "已吊销"
		}
		fmt.Printf("%-24s %-6s scopes=%-32s 到期=%s\n",
			p.PlatformID, state, p.Scopes, p.ExpiresAt.Format("2006-01-02"))
	}
	return nil
}
