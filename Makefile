# HGhub · 黄果短剧客户端 构建入口
# 前端：React + Vite + Tailwind（pnpm）；后端：Rust + Tauri 2（src-tauri/）

PNPM    ?= pnpm
CARGO   ?= cargo
VERSION := $(shell node -p "require('./src-tauri/tauri.conf.json').version" 2>/dev/null || echo unknown)

# 默认目标：编译完整桌面应用
.DEFAULT_GOAL := build

.PHONY: help
help: ## 显示所有可用目标
	@grep -E '^[a-zA-Z0-9_-]+:.*?## ' $(MAKEFILE_LIST) | awk 'BEGIN {FS = ":.*?## "}; {printf "  \033[36m%-22s\033[0m %s\n", $$1, $$2}'

node_modules: ## 依赖缺失时自动安装（内部目标）
	$(PNPM) install

.PHONY: install
install: node_modules ## 安装前端依赖

.PHONY: dev
dev: ## 启动开发模式（tauri dev，带热重载）
	$(PNPM) app:dev

.PHONY: build
build: | node_modules ## 编译当前平台的完整桌面应用（Release，含 DMG/deb/AppImage 等安装包）
	$(PNPM) app:build

.PHONY: build-web
build-web: ## 仅编译前端（tsc 类型检查 + vite build 到 dist/）
	$(PNPM) build

.PHONY: build-rust
build-rust: ## 仅编译 Rust 后端（Release）
	$(CARGO) build --release --manifest-path src-tauri/Cargo.toml

.PHONY: build-macos
build-macos: | node_modules ## 编译 macOS 通用版（universal，DMG + APP）
	$(PNPM) tauri build --config src-tauri/tauri.macos.conf.json --target universal-apple-darwin

.PHONY: build-macos-arm64
build-macos-arm64: | node_modules ## 编译 macOS Apple Silicon 版（arm64）
	$(PNPM) tauri build --config src-tauri/tauri.macos.conf.json --target aarch64-apple-darwin

.PHONY: build-macos-x64
build-macos-x64: | node_modules ## 编译 macOS Intel 版（x64）
	$(PNPM) tauri build --config src-tauri/tauri.macos.conf.json --target x86_64-apple-darwin

.PHONY: build-linux
build-linux: | node_modules ## 编译 Linux 安装包（deb + AppImage）
	$(PNPM) tauri build --bundles deb appimage

.PHONY: check
check: ## 前端类型检查（tsc --noEmit，含测试代码）
	$(PNPM) exec tsc --noEmit
	$(PNPM) exec tsc --project tsconfig.tests.json

.PHONY: test
test: ## 运行脚本测试（播放 + API 加载）
	$(PNPM) test:playback
	$(PNPM) test:api-loading

.PHONY: artifacts
artifacts: build ## 构建并把安装包收集到 artifacts/
	@mkdir -p artifacts
	@found=0; \
	for f in $$(find src-tauri/target -name '*.dmg'); do \
		cp "$$f" artifacts/; found=1; \
	done; \
	for f in $$(find src-tauri/target -name '*.deb'); do \
		cp "$$f" artifacts/; found=1; \
	done; \
	for f in $$(find src-tauri/target -name '*.AppImage'); do \
		cp "$$f" artifacts/; found=1; \
	done; \
	ls -lh artifacts/; \
	test "$$found" -eq 1 || (echo "未找到任何安装包产物" && exit 1)

.PHONY: clean
clean: ## 清理构建产物
	rm -rf dist/ artifacts/
	$(CARGO) clean --manifest-path src-tauri/Cargo.toml
