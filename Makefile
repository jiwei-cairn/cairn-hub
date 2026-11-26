# cairn-hub —— 发布与市场服务端
#
# 为什么有 Makefile：根目录是 package main。`go build main.go` 会生成
# main.exe，和 cairn-hub.exe 并存后容易启动到旧文件。统一走 make，并显式 -o。
#
# 跨平台：`VAR=x cmd` 前缀只有 POSIX shell 支持，故用 go env -w 设置交叉编译
# 目标，并在目标开头复位 / 结尾再复位（中断残留自动痊愈）。

BIN    := cairn-hub
GO     := go
DIST   := dist
BUILD  := $(GO) build -trimpath

ifeq ($(OS),Windows_NT)
RMDIST := cmd /c if exist $(DIST) rmdir /s /q $(DIST)
EXE    := .exe
else
RMDIST := rm -rf $(DIST)
EXE    :=
endif

.PHONY: all build run run-anon linux windows vet clean help

help:
	@echo "make build      本机编译唯一入口 cairn-hub（产物在当前目录）"
	@echo "make run        前台运行 hub（认证模式）"
	@echo "make run-anon   前台运行 hub（-anon-publish，仅业务流程验证）"
	@echo "make linux      交叉编译 linux/amd64 + arm64 产物到 dist/"
	@echo "make windows    交叉编译 windows/amd64 产物到 dist/"
	@echo "make vet        go vet + 单测 + 双平台编译（CI 门禁）"
	@echo "make clean      清理 dist/"

# 本机编译：显式 -o。根目录是 package main，`go build main.go` 会产出 main.exe。
build:
	$(BUILD) -o $(BIN)$(EXE) .
	@echo "构建完成：$(BIN)$(EXE)"
	@echo "启动前确认时间戳：$(BIN)$(EXE) 应为刚刚"

run: build
	./$(BIN)$(EXE) -root ./ota-root -addr :8090 -data ./hub-data

run-anon: build
	./$(BIN)$(EXE) -root ./ota-root -addr :8090 -data ./hub-data -anon-publish

all: linux windows

linux:
	$(GO) env -u GOOS GOARCH CGO_ENABLED
	$(GO) env -w GOOS=linux GOARCH=amd64 CGO_ENABLED=0
	$(BUILD) -o $(DIST)/$(BIN)-linux-amd64/$(BIN) .
	$(GO) env -w GOARCH=arm64
	$(BUILD) -o $(DIST)/$(BIN)-linux-arm64/$(BIN) .
	$(GO) env -u GOOS GOARCH CGO_ENABLED
	@echo "Linux 产物完成：$(DIST)/$(BIN)-linux-{amd64,arm64}/"

windows:
	$(GO) env -u GOOS GOARCH CGO_ENABLED
	$(GO) env -w GOOS=windows GOARCH=amd64 CGO_ENABLED=0
	$(BUILD) -o $(DIST)/$(BIN)-windows-amd64/$(BIN).exe .
	$(GO) env -u GOOS GOARCH CGO_ENABLED
	@echo "Windows 产物完成：$(DIST)/$(BIN)-windows-amd64/$(BIN).exe"

vet:
	$(GO) env -u GOOS GOARCH CGO_ENABLED
	$(GO) vet ./...
	$(GO) test ./...
	$(GO) env -w GOOS=windows GOARCH=amd64 CGO_ENABLED=0
	$(BUILD) ./...
	$(GO) env -w GOOS=linux
	$(BUILD) ./...
	$(GO) env -u GOOS GOARCH CGO_ENABLED
	@echo "质量门禁通过（vet + 单测 + windows/linux 编译）"

clean:
	$(RMDIST)
	@echo "已清理 $(DIST)"
