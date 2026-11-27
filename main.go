// cairn-hub 的唯一入口。业务账户和发布都在管理页完成。
// 启动参数写在 hub.yaml，不使用命令行参数。
//
//	go run .
//	管理页：http://127.0.0.1:8090/admin/
//	（生产在 hub.yaml 填写 tlsCert / tlsKey，或由反向代理终止 TLS）
package main

import (
	"log"
	"os"
	"path/filepath"
	"strings"

	"github.com/jiwei-cairn/cairn-hub/internal/config"
	"github.com/jiwei-cairn/cairn-hub/internal/server"
)

func main() {
	if len(os.Args) > 1 {
		log.Fatalf("启动参数写在 %s，不再使用命令行参数：%s", config.FileName, strings.Join(os.Args[1:], " "))
	}
	cwd, err := os.Getwd()
	if err != nil {
		log.Fatal(err)
	}
	exeDir := ""
	if exe, err := os.Executable(); err == nil {
		exeDir = filepath.Dir(exe)
	}
	cfg, path, created, err := config.Load(cwd, exeDir)
	if err != nil {
		log.Fatal(err)
	}
	if created {
		log.Printf("已生成默认配置 %s", path)
	} else {
		log.Printf("使用配置 %s", path)
	}
	if err := server.Run(cfg); err != nil {
		log.Fatal(err)
	}
}
