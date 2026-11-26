// cairn-hub 的唯一入口。业务账户和发布都在管理页完成。
//
//	go run . -root ./ota-root -addr :8090 -data ./hub-data
//	管理页：http://127.0.0.1:8090/admin/
//	（生产必须经 TLS：-tls-cert / -tls-key，或由反向代理终止）
package main

import (
	"flag"
	"log"

	"github.com/jiwei-cairn/cairn-hub/internal/server"
)

func main() {
	var cfg server.Config
	flag.StringVar(&cfg.Root, "root", "ota-root", "静态托管根目录（结构：{root}/cairn/…）")
	flag.StringVar(&cfg.Addr, "addr", ":8090", "监听地址")
	flag.StringVar(&cfg.Data, "data", "hub-data", "数据目录（内容签名密钥 + 账户库）")
	flag.StringVar(&cfg.TLSCert, "tls-cert", "", "TLS 证书路径（空 = 明文 HTTP；生产必须 TLS 或反代终止）")
	flag.StringVar(&cfg.TLSKey, "tls-key", "", "TLS 私钥路径")
	flag.BoolVar(&cfg.AnonPublish, "anon-publish", false, "匿名模式：跳过升级与发布的业务账户校验（仅限流程验证，生产禁止）")
	flag.StringVar(&cfg.AdminToken, "admin-token", "", "管理页口令（空则每次启动生成并写入 data/admin.token）")
	flag.BoolVar(&cfg.Faults, "faults", false, "开启 /cairn 故障注入（bad-hash|corrupt|slow|500），仅限开发验证")
	flag.Parse()

	if err := server.Run(cfg); err != nil {
		log.Fatal(err)
	}
}
