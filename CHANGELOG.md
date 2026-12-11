# 更新日志 (Changelog)

本项目遵循语义化版本规范，本文件记录公开版本的主要演进内容。

## [Unreleased]

### 安全
- **修复反向代理部署下来源白名单失效**：此前回环地址被无条件放行，按推荐方式「监听 `127.0.0.1` + Nginx 反代」部署时，`INFRASCOPE_ALLOWED_CIDRS` 会被整体绕过。现改为：TCP 对端为回环地址或可信代理时，按 `X-Forwarded-For`（从右向左跳过可信代理）与 `X-Real-IP` 还原真实客户端地址后校验，两者需同时满足白名单；非可信对端发来的转发头一律忽略，转发头无法解析时拒绝访问。本机直接访问（无转发头）仍放行。
- 新增 `INFRASCOPE_TRUSTED_PROXIES` 环境变量，用于 Nginx 与 InfraScope 分机部署时登记可信代理地址。
- `INFRASCOPE_ALLOWED_CIDRS` / `INFRASCOPE_TRUSTED_PROXIES` 支持裸 IP；`0.0.0.0/0` 视为不限制来源，同时覆盖 IPv6 客户端。
- **安装脚本不再覆盖已配置的来源白名单**：`install.sh` 此前每次安装/升级都会把 `data/server.env` 的 `INFRASCOPE_ALLOWED_CIDRS` 重写为 `0.0.0.0/0`（非 systemd 启动路径更是直接写死），导致运维手工配置的来源限制在升级后静默失效。现改为优先级 `--allowed-cidrs` / 同名环境变量 > 升级前已有配置 > `0.0.0.0/0` 默认值，并新增 `--allowed-cidrs` 安装选项。

## [v1.0.0] - 2026-12-09（首个公开开源版本）

### 核心能力
- **全栈只读巡检引擎**：覆盖主机硬件/IPMI 传感器、PCIe 资产、RAID 阵列（`storcli`/`perccli`/`sas2ircu`/`sas3ircu`/`ssacli`/`arcconf`/`megacli`）、磁盘 SMART/NVMe 与慢盘尾延迟 P95/P99 分析、OS 内核状态与网络吞吐。
- **GPU / NPU 异构算力遥测**：支持 NVIDIA（`nvidia-smi` + Xid/ECC）、华为昇腾（`npu-smi`）、海光 DCU、AMD、寒武纪 MLU、摩尔线程与天数智芯遥测及计算节点汇聚。
- **KVM 虚拟化与交互式网络拓扑**：自动测绘物理网卡、Bond、Bridge、VLAN、SR-IOV VF、OVS/VXLAN/Patch/Controller、VFIO 直通设备、路由与虚拟网关 NAT 规则，关联 `virsh domstats` 实时负载及计算节点拓扑，支持 SVG/PNG 导出。
- **多厂商接入交换机监控**：支持 SSH PTY（H3C Comware v5/v7、Huawei VRP、Ruijie RGOS、Cisco IOS/NX-OS、SONiC）与纯 Go 标准库 SNMP v2c（含 `ENTITY-MIB`/环境传感器/光模块 DDM 遥测），支持宿主机网口关联与端口错包增量追踪（`data/switch_err_baseline.json`）。
- **容器运行时与服务启动依赖**：支持 Docker 与 containerd 枚举；支持通过 Web 在线编辑 `profiles/services.json` 服务依赖模板，自动检测循环依赖、计算启动层级并校验就绪顺序。
- **告警治理与多通道分级通知**：支持故障诊断静音（24h / 7 天 / 永久）、阈值自定义、存储挂载基线一键捕获及主通道 + 多分流通道 Webhook 推送（钉钉 / 企业微信 / 飞书 / 通用 JSON）与历史流水追踪。
- **双主题控制台与夜间大屏模式**：支持「精密浅色」与「夜间大屏」主题切换、全屏大屏、60 秒定时自动刷新开关、多格式报告导出（HTML / Word DOCX / CSV / JSON）与历史基线对比（Diff）。
- **多集群统一总控（`--hub-only`）**：同一二进制支持总控角色部署（不采集主控机自身指标），集中汇聚多集群健康状态，支持顶栏任意页面跨集群切换、远程触发巡检及安全代理转发（兼容 Nginx `/` 与 `/infrascope/` 子路径反代）。

### 安全
- **SSH 主机密钥校验**：计算节点探测、虚拟网关探测与交换机 SSH PTY 会话不再使用 `StrictHostKeyChecking=no` + `UserKnownHostsFile=/dev/null`，改为 `accept-new`（首次信任）并持久化至 `data/ssh_known_hosts`；主机公钥变更时拒绝连接，计算节点在「故障诊断」中标记为高风险并给出 `ssh-keygen -R` 处置命令。

### 工程化与构建
- 纯 Go 1.23 标准库构建（零第三方模块依赖），原生支持 Linux `x86_64`、`aarch64` 与龙芯 `loongarch64` 静态二进制打包及 `systemd` 一键托管脚本。
- **版本号单一来源**：移除 `main.go` 中硬编码的版本常量，改由 `scripts/package-release.sh` 读取根目录 `VERSION` 并通过 `-ldflags "-X main.version=..."` 注入（未注入时显示 `dev`）；前端标题与品牌栏版本改为从 `/api/info` 动态获取；Release 工作流新增 Git Tag 与 `VERSION` 一致性校验。
