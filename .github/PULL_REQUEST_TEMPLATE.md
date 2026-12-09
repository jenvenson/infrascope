## 变更摘要

<!-- 简要说明本次 PR 的改动目的、背景与实现方式 -->

- 关联 Issue：Fixes # / Related #

## 变更类型

- [ ] 新特性（如新增交换机 NOS 驱动、硬件/算力遥测适配）
- [ ] 问题修复（Bug Fix）
- [ ] 安全加固
- [ ] 文档或部署运维手册更新
- [ ] CI / 构建脚本 / 工程化优化

## 合并前自查清单

请对照 [CONTRIBUTING.md](../CONTRIBUTING.md) 完成以下核查：

- [ ] 后端仅使用 Go 1.23+ 标准库，未引入第三方 `go.mod` 依赖
- [ ] 所有主机、计算节点与网络设备采集均保持**纯只读**语义，不修改目标环境配置
- [ ] 前端 `src/index.html` 未使用 `innerHTML` 与 `transition: all`，交互与接口路径兼容 Nginx 子路径反代
- [ ] 已在本地通过 `gofmt -l src/*.go`、Linux 三架构 `go vet`（`amd64` / `arm64` / `loong64`）与 `go test -race ./...`
- [ ] 提交代码、测试夹具与日志/截图均已脱敏，不含真实内网 IP、Token、密钥或客户环境信息
