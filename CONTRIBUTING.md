# 贡献指南 (Contributing)

感谢您关注并参与 **InfraScope** 开源项目！无论是提交 Bug 报告、补充多厂商交换机/硬件适配，还是优化可视化控制台与文档，我们都非常欢迎。

## 技术栈与核心约束

为了保持**极低部署门槛与供应链安全性**，所有代码提交需遵守以下原则：

1. **后端（`src/*.go`）**：
   - 仅使用 **Go 1.23+ 标准库**（禁止引入第三方 `go.mod` 依赖）。
   - 必须保证 Linux `amd64`、`arm64`、`loong64` 三架构 `CGO_ENABLED=0` 静态交叉编译通过且零 `go vet` 告警。
   - 所有采集命令与远程连接均须保持**纯只读**语义，不得修改宿主机、计算节点或网络设备配置。
   - 凭据与运行期状态文件统一使用 `atomicWriteFile0600`（`0600` 权限）持久化，禁止脱敏前写入报告或 API 响应。
2. **前端（`src/index.html`）**：
   - 原生 Vanilla HTML/CSS/JS 单文件架构，支持浅色工作台与夜间大屏双主题。
   - **安全规范**：严禁使用 `innerHTML`（统一通过 `document.createElement` / `textContent` 构建 DOM）；所有交互与状态变更需兼容任意 Nginx 子路径（通过 `apiUrl()`）。
   - **样式规范**：禁止使用 `transition: all`（须显式列举过渡属性），尊重 `prefers-reduced-motion`。

## 本地开发与验证命令

在提交 PR 前，请本地运行以下完整校验（在仓库根目录与 `src/` 目录执行）：

```sh
# 1. Go 代码格式化检查
gofmt -w src/*.go
test -z "$(gofmt -l src/*.go)"

# 2. 前端 JS 语法、零 innerHTML、零 transition:all 检查
node -e '
const fs = require("fs");
const h = fs.readFileSync("src/index.html", "utf8");
const scripts = [...h.matchAll(/<script>([\s\S]*?)<\/script>/g)];
scripts.forEach(s => new Function(s[1]));
console.log("scripts:", scripts.length, "innerHTML:", (h.match(/innerHTML/g)||[]).length, "transition:all:", (h.match(/transition:\s*all/g)||[]).length);
'

# 3. 三架构静态检查与单元测试（含竞态检测）
cd src
GOOS=linux GOARCH=amd64 go vet ./...
GOOS=linux GOARCH=arm64 go vet ./...
GOOS=linux GOARCH=loong64 go vet ./...
go test -v ./...
go test -race ./...

# 4. （可选）构建离线安装包
cd ..
./scripts/package-release.sh --build
```

## 版本号管理

版本号唯一来源为仓库根目录 `VERSION` 文件，发版时只需修改该文件（Tag 须为 `v` + `VERSION` 内容，Release 工作流会校验）。`scripts/package-release.sh --build` 会自动通过 `-ldflags "-X main.version=$(cat VERSION)"` 注入；本地直接 `go build` 时版本显示为 `dev`。

## 提交信息约定

推荐使用清晰的 Conventional Commits 前缀：
- `feat:` 新增特性（如新交换机 NOS 驱动、新采集模块）
- `fix:` 修复问题
- `docs:` 文档或运维手册更新
- `test:` 单元测试补充
- `chore:` 构建脚本、CI 或工程化调整

## 开源许可

提交代码即表示您同意您的贡献将在项目的 [Apache License 2.0](LICENSE) 协议下发布。
