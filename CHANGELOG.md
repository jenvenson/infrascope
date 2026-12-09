# 更新日志 (Changelog)

本项目遵循语义化版本规范，本文件记录公开版本的主要演进内容。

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

### 工程化与构建
- 纯 Go 1.23 标准库构建（零第三方模块依赖），原生支持 Linux `x86_64`、`aarch64` 与龙芯 `loongarch64` 静态二进制打包及 `systemd` 一键托管脚本。
