// Package config 从 hub.yaml 读取启动参数。
// 进程不再接受命令行参数。相对路径相对于 hub.yaml 所在目录。
package config

import (
	"bytes"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/jiwei-cairn/cairn-hub/internal/server"
	"gopkg.in/yaml.v3"
)

const FileName = "hub.yaml"

const template = `# cairn-hub 配置。修改后重启进程生效。
# 相对路径相对于本文件所在目录。

# 静态托管根目录，结构为 {root}/cairn/…
root: ota-root

# 监听地址
addr: ":8090"

# 数据目录：内容签名密钥、业务账户库、admin.token
data: hub-data

# TLS 证书与私钥。都留空则明文 HTTP。生产请填写，或在反向代理上终止 TLS。
tlsCert: ""
tlsKey: ""

# 管理页口令。留空则每次启动重新生成，写入 data/admin.token。
# 填写后固定使用该口令，且不写入 admin.token。
adminToken: ""

# 联调用。true 时升级和发布不校验业务账户。生产必须为 false。
anonPublish: false

# 开发验证。true 时 /cairn 接受 ?fault=bad-hash|corrupt|slow|500。
faults: false
`

// Load 读取配置。cwd 与 exeDir 由调用方传入，便于测试。
// 查找顺序：工作目录下的 hub.yaml，其次可执行文件旁边的 hub.yaml。
// 两处都没有时，在工作目录生成一份默认文件再读取。
// created 为 true 表示这次新建了文件。
func Load(cwd, exeDir string) (server.Config, string, bool, error) {
	if cwd == "" {
		return server.Config{}, "", false, fmt.Errorf("无法确定工作目录")
	}
	path, created, err := locate(cwd, exeDir)
	if err != nil {
		return server.Config{}, "", false, err
	}
	cfg, err := readFile(path)
	if err != nil {
		return server.Config{}, path, created, err
	}
	return cfg, path, created, nil
}

func locate(cwd, exeDir string) (string, bool, error) {
	cwdFile := filepath.Join(cwd, FileName)
	if st, err := os.Stat(cwdFile); err == nil && !st.IsDir() {
		return cwdFile, false, nil
	}
	if exeDir != "" && !ephemeralExe(exeDir) {
		exeFile := filepath.Join(exeDir, FileName)
		if st, err := os.Stat(exeFile); err == nil && !st.IsDir() {
			return exeFile, false, nil
		}
	}
	if err := os.WriteFile(cwdFile, []byte(template), 0o644); err != nil {
		return "", false, fmt.Errorf("生成默认配置 %s 失败: %w", cwdFile, err)
	}
	return cwdFile, true, nil
}

// ephemeralExe 跳过 go run 的临时目录，避免把配置写进缓存。
func ephemeralExe(dir string) bool {
	return strings.Contains(filepath.ToSlash(dir), "go-build")
}

func readFile(path string) (server.Config, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return server.Config{}, fmt.Errorf("读取配置 %s 失败: %w", path, err)
	}
	var f file
	dec := yaml.NewDecoder(bytes.NewReader(raw))
	dec.KnownFields(true)
	if err := dec.Decode(&f); err != nil && err != io.EOF {
		return server.Config{}, fmt.Errorf("解析配置 %s 失败: %w", path, err)
	}
	cfg := server.Config{
		Root:        strings.TrimSpace(f.Root),
		Addr:        strings.TrimSpace(f.Addr),
		Data:        strings.TrimSpace(f.Data),
		TLSCert:     strings.TrimSpace(f.TLSCert),
		TLSKey:      strings.TrimSpace(f.TLSKey),
		AnonPublish: f.AnonPublish,
		AdminToken:  strings.TrimSpace(f.AdminToken),
		Faults:      f.Faults,
	}
	if cfg.Root == "" {
		cfg.Root = "ota-root"
	}
	if cfg.Addr == "" {
		cfg.Addr = ":8090"
	}
	if cfg.Data == "" {
		cfg.Data = "hub-data"
	}
	base := filepath.Dir(path)
	cfg.Root = absRel(base, cfg.Root)
	cfg.Data = absRel(base, cfg.Data)
	cfg.TLSCert = absRel(base, cfg.TLSCert)
	cfg.TLSKey = absRel(base, cfg.TLSKey)
	if (cfg.TLSCert == "") != (cfg.TLSKey == "") {
		return server.Config{}, fmt.Errorf("配置 %s：tlsCert 和 tlsKey 需要一起填写", path)
	}
	return cfg, nil
}

func absRel(base, p string) string {
	if p == "" || filepath.IsAbs(p) {
		return p
	}
	return filepath.Join(base, p)
}

type file struct {
	Root        string `yaml:"root"`
	Addr        string `yaml:"addr"`
	Data        string `yaml:"data"`
	TLSCert     string `yaml:"tlsCert"`
	TLSKey      string `yaml:"tlsKey"`
	AnonPublish bool   `yaml:"anonPublish"`
	AdminToken  string `yaml:"adminToken"`
	Faults      bool   `yaml:"faults"`
}
