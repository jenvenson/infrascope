# InfraScope

[![CI](https://github.com/jenvenson/infrascope/actions/workflows/ci.yml/badge.svg)](https://github.com/jenvenson/infrascope/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/jenvenson/infrascope)](https://github.com/jenvenson/infrascope/releases)
![License](https://img.shields.io/badge/License-Apache--2.0-blue.svg)
![Go Version](https://img.shields.io/badge/Go-1.23%2B%20Stdlib%20Only-00ADD8.svg)
![Arch](https://img.shields.io/badge/Arch-amd64%20%7C%20arm64%20%7C%20loong64-informational.svg)
![Mode](https://img.shields.io/badge/Mode-Read--Only%20%7C%20Agentless-success.svg)

面向物理服务器、虚拟化节点与小型算力集群的**免安装、离线优先、纯只读**基础设施健康巡检与故障诊断平台。

基于 Go 1.23 纯标准库构建（零第三方模块依赖），原生内嵌静态 HTML/CSS/JS 控制台，支持 Linux `x86_64`（`amd64`）、`aarch64`（`arm64`）与龙芯 `loongarch64`（`loong64`）静态链接单二进制运行。不安装宿主机软件、驱动或系统代理，不修改系统、RAID、网络或容器配置。

---

## 界面效果预览

> 以下示例截图均来自实际部署环境控制台（已对真实 IP 地址、主机名、集群名等环境信息进行脱敏处理）。

### 1. 健康总览（精密浅色 & 夜间大屏模式）

| 精密浅色主题 | 夜间大屏模式 |
| :---: | :---: |
| ![健康总览-精密浅色](docs/screenshots/health-overview-light.png) | ![健康总览-夜间大屏](docs/screenshots/health-overview-dark.png) |

### 2. 多集群统一总控（`--hub-only`）与交互式网络拓扑

| 多集群统一总控台 | 端到端交互式网络拓扑 |
| :---: | :---: |
| ![多集群总览](docs/screenshots/multi-cluster.png) | ![网络拓扑与网关](docs/screenshots/network-topology.png) |

### 3. 物理交换机遥测、GPU 算力与计算节点监控

| 物理交换机监控 | NVIDIA GPU 深度实时监控 |
| :---: | :---: |
| ![交换机监控](docs/screenshots/switch-monitor.png) | ![GPU与算力](docs/screenshots/gpu-compute.png) |

<details>
<summary>展开查看：计算节点网络与集群连通性监控</summary>

![网卡与集群监控](docs/screenshots/nic-cluster.png)

</details>

---

## 快速部署与运行

### 1. 生产环境离线包一键安装 / 升级

前往 [GitHub Releases](https://github.com/jenvenson/infrascope/releases) 下载对应架构的离线发布包（`linux-all` 全架构包或单架构包）及 `.sha256` 校验文件，解压后执行内置 `install.sh`（默认安装至 `/opt/infrascope`，升级时自动保留现有 `data/`、`reports/`、`config/` 等运行数据）：

```sh
sha256sum -c infrascope-v*-linux-all.tar.gz.sha256
tar -xzf infrascope-v*-linux-all.tar.gz
sudo ./infrascope/install.sh --dir /opt/infrascope --restart --port 8765
```

常用安装选项：

- `--dir <目录>`：安装目标目录（默认 `/opt/infrascope`，需 `root:root` 拥有且无组/其他写权限）
- `--host <地址>` / `--port <端口>`：监听地址与端口（默认 `0.0.0.0:8765`）
- `--token <令牌>`：显式指定访问令牌（不传则沿用已有 `data/server.token` 或自动生成 48 位随机十六进制令牌）
- `--allowed-cidrs <列表>`：来源白名单，逗号分隔的 CIDR 或裸 IP（默认 `0.0.0.0/0`，即不限制来源；升级时未显式指定则沿用 `data/server.env` 中已有配置）
- `--restart`：同步文件后安全重启服务
- `--systemd`：写入并启用 `/etc/systemd/system/infrascope.service` 开机自启托管

### 2. 免安装便携运行

无需安装到系统目录，直接在解压目录启动（`run.sh` 自动识别当前 CPU 架构并拉起对应二进制）：

```sh
cd infrascope
./run.sh --version
./run.sh --host 127.0.0.1 --port 8765
```

若通过管理网段或 VPN 远程访问，建议配合 `INFRASCOPE_ALLOWED_CIDRS` 限制来源网段（示例网段请按实际环境修改）：

```sh
INFRASCOPE_ALLOWED_CIDRS='10.20.0.0/24' ./run.sh --host 0.0.0.0 --port 8765
```

打开浏览器访问 `http://<服务器地址>:8765`，输入启动时输出的访问令牌（或 `data/server.token`）即可进入控制台。

#### 可选：通过 Nginx 反向代理隐藏 `8765` 端口

若生产环境不对外放开 `8765` 端口，可让 InfraScope 仅监听回环地址 `127.0.0.1:8765`，再由 Nginx 统一转发（支持独立 HTTPS 域名或挂载在已有站点的 `/infrascope/` 子路径下）：

```sh
sudo ./infrascope/install.sh --dir /opt/infrascope --restart --host 127.0.0.1 --port 8765
sudo cp deploy/nginx/infrascope.conf /etc/nginx/conf.d/infrascope.conf
sudo nginx -t && sudo systemctl reload nginx
```

完整配置模板（含 HTTPS 与 `/infrascope/` 子路径转发、240s 长巡检超时与 Bearer Token 透传）见 [deploy/nginx/infrascope.conf](deploy/nginx/infrascope.conf)。

### 3. 命令行参数与环境变量

- **命令行参数**：
  - `--home <目录>`：指定工作根目录（默认取二进制上级目录）
  - `--host <地址>`：HTTP 监听地址（默认 `127.0.0.1`）
  - `--port <端口>`：HTTP 监听端口（默认 `8765`）
  - `--import-tool <包路径> --sha256 <校验值>`：校验并导入可信离线便携工具包
  - `--version`：显示版本号并退出
- **环境变量**：
  - `INFRASCOPE_TOKEN`：自定义访问令牌（至少 24 个字符；未设置时自动随机生成）
  - `INFRASCOPE_ALLOWED_CIDRS`：允许访问控制台与 API 的逗号分隔 CIDR 列表（也接受裸 IP）。未设置时不做来源限制；通过 Nginx 反代时按代理写入的 `X-Forwarded-For` / `X-Real-IP` 还原真实客户端地址后再校验，两个头同时存在时需都落在白名单内
  - `INFRASCOPE_TRUSTED_PROXIES`：可选，额外的可信反向代理地址列表（CIDR 或裸 IP）。仅当 TCP 对端属于该列表（回环地址始终可信）时才采信转发头，其余对端发来的 `X-Forwarded-For` / `X-Real-IP` 一律忽略。Nginx 与 InfraScope 分机部署时必须配置此项
  - `INFRASCOPE_MAX_REPORTS`：本地 `reports/` 目录保留的最近报告上限

---

## 核心功能模块

控制台左侧导航分为 **5 大分组**：**总览与诊断**、**物理硬件**、**操作系统**、**网络与集群**、**容器与服务**。

### 1. 系统资产、硬件健康与性能趋势

- **系统与主机资产**：解析 `/etc/os-release` 及国产/传统发行版回退文件（麒麟、UOS、openEuler、Loongnix、CentOS、RHEL 等）、架构（`amd64` / `arm64` / `loong64`）、内核、CPU（含 ARM64 鲲鹏/飞腾与龙芯识别）、DMI 与 PCI 设备清单。
- **硬件健康与内核检查**：汇总 IPMI/BMC 传感器（温度、风扇、电源、PSU 冗余）、EDAC 内存 ECC 错误、内核参数与异常日志信号（OOM、`I/O error`、PCIe AER、Thermal Throttling 等）。
- **实时采样 + 本地 24h / 7d 性能趋势**：
  - 前台访问期间每 5 秒只读采样 CPU、IOWait、Load、内存、Swap、块设备 IOPS/延迟/队列、网卡吞吐与错包（带计数器回绕保护）及进程 Top 排行。
  - 后台每 60 秒轻量持久化 1 次性能快照至 `data/metrics_history.jsonl`（默认保留 7 天、自动滚动压缩），支持在「性能监控」页面查看 `1h` / `6h` / `24h` / `7d` SVG 趋势曲线（降采样时保留尖峰以捕获夜间负载、IO 抖动与 GPU 温度峰值）。

### 2. 存储、RAID 与磁盘健康

- **RAID 阵列**：读取 Linux 软件 RAID（`/proc/mdstat` 与 sysfs degraded/rebuild 状态），并按 PCI 硬件匹配多厂商只读 CLI 解析：
  - `storcli` / `storcli2` / `perccli`（JSON 虚拟盘与物理盘）
  - `sas2ircu` / `sas3ircu`（IR 卷状态）
  - `ssacli`、`arcconf`（多控制器 `LIST` + `GETCONFIG`）、`megacli`（`-LDInfo` + `-PDList`）
  - 工具缺失或执行受限时明确标记“采集受限”，绝不将未知状态误判为正常。
- **磁盘健康与实时性能**：NVMe 优先读取 `nvme smart-log`（回退 `smartctl -A -j`），SATA/SAS 读取 `smartctl` SMART 指标、温升、寿命与介质错误；提供实时磁盘读写吞吐、IOPS 与队列深度观测。
- **存储、挂载与容器一致性**：FC/iSCSI/multipath 发现、NFS/CIFS 挂载记录（远端 FS 不主动阻塞 `statfs`）、`/etc/fstab` 校验与容器 bind/volume 一致性核对；并在「存储与挂载」页面提供 **Web 在线挂载基线管理**，支持**一键从当前正常挂载生成基线**（自动匹配 `fstab` 中稳定的 `UUID` / 远端地址）并在线增删保存至 `config/storage-baseline.json`（`0600`）。

### 3. GPU / NPU 与算力集群聚合

- **本机算力卡**：自动过滤常见板载 BMC 显卡（ASPEED、Matrox、华为 Hi171x），支持 **NVIDIA**（`nvidia-smi`）、**华为昇腾**（`npu-smi`）、**海光 DCU**（`hy-smi` / `rocm-smi`）、**AMD**（`amd-smi` / `rocm-smi`）、**寒武纪 MLU**（`cnmon`）、**摩尔线程**（`mthreads-gmi`）与**天数智芯**（`ixsmi`）只读遥测。
- **远端计算节点 GPU 汇总**：在「GPU 与算力」与「网卡与集群监控」同步汇聚远端计算节点的 GPU 利用率、显存、温度、功耗与 Xid 异常。

### 4. 网络拓扑、本机 KVM 虚机与计算节点监控

- **交互式网络拓扑**：自动测绘本机物理网口、Bond、Bridge、VLAN、SR-IOV VF、OVS（`vsctl`/`ofctl`/`dpctl`、VXLAN 隧道、Patch 对接、Controller/FailMode）、VFIO 直通设备、IPv4 路由与 NAT 规则；准确区分 L2/VXLAN 无三层接口但正常二层转发的 OVS 网桥与空闲无挂载网桥，避免假红灯误报；支持拓扑搜索、状态筛选与 **SVG / PNG** 导出。
- **本机 KVM / libvirt 虚拟机监控与实时负载**：枚举本机及计算节点虚机状态（`running` / `shut off` / `paused` / `crashed`）、vCPU、分配内存、磁盘、`virsh domifaddr`、dnsmasq lease 及 `virsh domstats` **实时 CPU 使用率、实际内存 RSS 占用与网卡收发流量/丢包**；自动与 OVS/Bridge/物理网卡/VFIO 拓扑关联并支持双向高亮跳转；`crashed` / `paused` 状态自动纳入统一告警。
- **计算节点并发采集与统一健康巡检**：
  - 节点发现可融合 `/etc/hosts`、`~/.ssh/config`、本机 ARP 邻接表与 `config/environment.json` 中的 `custom_nodes`（支持界面可视化配置与 SSH 参数校验）。
  - 本机采集、交换机巡检、计算节点健康与远端拓扑采取**全流程并行编排**，并发只读采集远端计算节点网络/OVS/虚机/容器拓扑，以及**磁盘使用率、只读挂载（`ro`）、RAID 降级、GPU 温度/Xid 与内核 `dmesg` 严重错误**，统一进入巡检报告与「故障诊断」告警。

### 5. 交换机只读监控与错包增量追踪

- **SSH PTY + SNMP v2c 双模式共存**：
  - **SSH 模式**：通过只读 PTY 会话适配 **H3C Comware（v5/v7）**、**Huawei VRP**、**Ruijie RGOS**、**Cisco IOS/IOS-XE/NX-OS** 与 **SONiC**。
  - **SNMP v2c 只读模式**：纯 Go 标准库 ASN.1 BER + UDP 实现，采集标准 MIB-II、`IF-MIB`、`IP-MIB`、ARP、MAC FDB（`Q-BRIDGE-MIB`/`BRIDGE-MIB`）、VLAN/PVID、`LLDP-MIB`、`ENTITY-MIB` 及厂商 CPU/内存/电源/风扇/温度与光模块 DDM MIB（支持 H3C Comware、Huawei VRP、Cisco ENVMON 等）；与现有 SSH 配置平滑共存（旧配置未填 `protocol` 时默认保持 `ssh`）。
- **拓扑关联与故障定位**：基于交换机 MAC 表、ARP 表与 LLDP 邻居自动匹配本机与计算节点物理网卡，精准标注接入端口、VLAN 与光模块收发光功率/光衰。
- **错包增量（Delta）基线追踪**：自动持久化各端口历史错包基线至 `data/switch_err_baseline.json`（`0600`），实时计算 `InErrors` / `OutErrors` 增量——**持续新增错包（`> 0`）升级为高风险**，仅存量历史错包保持为警告（`+0`），并支持界面筛选“错包端口”。

### 6. 容器运行时、服务启动依赖与统一诊断报告

- **容器与服务**：Docker Unix Socket 只读枚举 + containerd（`crictl`/`nerdctl`/`ctr`）统一纳管；「服务启动依赖」支持通过 Web 在线 JSON 编辑器管理通用模板 `profiles/services.json`，支持一键载入通用微服务示例、精确/通配符匹配、循环依赖检测与就绪状态评估。
- **统一故障诊断、告警静音与多通道分级推送**：
  - 在「故障诊断」集中分级展示高风险 / 警告问题及排查建议；支持对已知维护期告警一键**临时静音（24h / 7 天 / 永久）**并持久化于 `data/alert_silences.json`，被静音告警不计入活动告警红点且不触发定时推送，可随时解除恢复。
  - 在「告警与阈值设置」支持自定义阈值（`config/thresholds.json`）、集群环境配置（`config/environment.json`）、**主通道 + 多分流通道分级路由**（如高风险单推值班群）以及**Webhook 推送历史流水追溯**（`data/webhook_history.jsonl`，保留最近 200 条）。
- **工具中心在线管理**：自动识别 OS/硬件推荐命令与依赖状态，并支持直接在控制台对 `tools/<arch>/` 下的预置及导入便携工具执行**启用、禁用或删除**操作。
- **多格式报告与版本 Diff**：巡检报告自动保存至 `reports/`，支持 **JSON**、**HTML**（浏览器可直接打印为 PDF）、**CSV**（UTF-8 BOM）与 **Word DOCX** 导出，并支持任意两次历史巡检报告的差异对比（Diff）。

### 7. 多集群统一总控与一键切换（`--hub-only`）

- **同一程序支持总控 / 单机双角色**：在每个环境集群控制节点按常规模式部署并启动 InfraScope；在独立总控台节点部署同一个离线包并开启 `--hub-only`（或 `sudo ./install.sh --systemd --hub-only`）：
  - **纯总控模式不监控主控机自身**：自动跳过本机后台巡检、慢盘监控与历史指标采样，登录首屏即进入「多集群总览」，集中展示所有纳管集群的在线状态、延迟、主机信息、高风险/警告统计与最近巡检时间。
  - **一键进入与任意模块秒级切换**：在控制台顶部「集群切换器」可随时在不同集群间切换，停留在任意模块（如「交换机监控」「网络拓扑与网关」）实时拉取目标集群数据，支持直接触发远程巡检与导出报告。
  - **安全代理隔离**：在「多集群总览 → 纳管集群接入管理」录入各集群 Endpoint（兼容独立端口或 Nginx 子路径如 `https://domain/infrascope`）与访问令牌；远端令牌仅保存于主控节点 `data/clusters.json`（`0600` 权限），代理接口强制只允许访问已登记集群并屏蔽云元数据 SSRF 地址。

---

## 目录结构与便携工具包

```text
infrascope/
├── VERSION                  # 当前版本号（1.0.0）
├── LICENSE                  # Apache-2.0 开源协议
├── README.md                # 项目说明文档
├── run.sh                   # 自动识别架构并启动（默认 umask 077）
├── install.sh               # 离线发布包内置：生产一键安装 / 升级 / systemd 托管脚本
├── bin/                     # 三架构静态二进制：infrascope-linux-{amd64,arm64,loong64}
├── tools/                   # 按架构存放的离线只读硬件工具（受信任链权限保护；开源仓默认不含第三方二进制）
│   ├── x86_64/              # 预留目录（可按规范打包/导入 smartctl、nvme、storcli 等）
│   ├── aarch64/             # 预留目录（可按规范补充便携工具）
│   └── loongarch64/         # 预留目录（可按规范补充便携工具）
├── config/                  # 运行/模板配置目录（运行期实际配置写入 data/ 与 config/*.json）
│   └── storage-baseline.example.json
├── profiles/                # 服务启动依赖模板目录（含 services.example.json，自定义保存至 services.json）
├── scripts/                 # package-release.sh、bundle-tools.sh、verify-distro.sh
├── docs/                    # 运维手册、工具包规范、实机验收清单及界面预览截图（screenshots/）
├── data/                    # 运行期状态：token、switches.json、metrics_history.jsonl、err baseline、ssh_known_hosts
└── reports/                 # 历史巡检 JSON 报告
```

- 开源仓库默认不随包附带第三方外部工具二进制（`tools/<arch>/` 仅保留架构目录与说明）；如需在离线主机补充 `smartctl`、`nvme`、`storcli`、`sas3ircu`、`perccli`、`ssacli`、`arcconf`、`megacli`、`npu-smi` 等便携工具，可通过 `./scripts/bundle-tools.sh` 在已有环境制作离线便携包，再通过 `./run.sh --import-tool <路径> --sha256 <SHA256>` 或控制台「工具中心」安全导入。仅支持便携 TAR.GZ/ZIP 工具包，不接受 RPM/DEB 安装。
- 详细部署、日常维护、令牌轮换与故障排查请参阅 [docs/运维部署与维护操作手册.md](docs/运维部署与维护操作手册.md)；工具包制作与发行版验收请参阅 [docs/工具包规范.md](docs/工具包规范.md) 与 [docs/多发行版实机验收清单.md](docs/多发行版实机验收清单.md)。

---

## 安全模型与使用边界

1. **纯只读与最小变更**：所有主机、容器、KVM、计算节点及交换机采集均遵循只读原则，不在目标机安装守护进程或内核驱动。
2. **令牌与网络边界**：全接口强制校验访问令牌（恒定时间比对）；默认绑定 `127.0.0.1`，开放局域网或管理网段监听时应配合 `INFRASCOPE_ALLOWED_CIDRS`、受控 VPN 或主机防火墙使用（当前版本未内置 TLS/HTTPS 与多用户角色权限分离，请勿将普通 HTTP 端口直接暴露至公网）。经 Nginx 反代时来源校验基于代理转发的客户端地址，因此反代链路本身必须是可信的；Nginx 与 InfraScope 分机部署时需用 `INFRASCOPE_TRUSTED_PROXIES` 显式登记代理地址。
3. **凭据与工具信任链保护**：交换机密码/SNMP 团体字、`thresholds.json`、`environment.json`、`metrics_history.jsonl`、`switch_err_baseline.json` 均以 `0600` 原子写入保存；`tools/` 下所有二进制受属主及非组/其他写权限校验保护，防止非授权篡改或提权执行。

---

## 源码测试、构建与离线打包

源码位于 `src/`，仅依赖 Go 1.23+ 标准库（`CGO_ENABLED=0` 静态编译）：

```sh
# 1. 运行全部单元测试（60 项）与竞态检测
cd src
go test -v ./...
go test -race ./...

# 2. 跨架构静态检查
GOOS=linux GOARCH=amd64 go vet ./...
GOOS=linux GOARCH=arm64 go vet ./...
GOOS=linux GOARCH=loong64 go vet ./...

# 3. 回归工程根目录：自动重新编译三架构二进制并生成干净离线发布包（含 SHA256SUMS）
cd ..
./scripts/package-release.sh --build
```

打包脚本会自动清理 macOS 元数据（`.DS_Store`、`._*`、xattrs），验证 ELF 魔数，并剔除本地 `data/` 与 `reports/`，输出至 `dist/infrascope-offline-*.tar.gz` 及 `.sha256` 校验文件。也可通过 `--arch amd64` 生成单架构精简包。各发行版（Ubuntu、CentOS、麒麟、UOS、openEuler 等）现场快速 smoke 校验可使用 `./scripts/verify-distro.sh`。

---

## 版本升级与数据保留

1. 解压新版离线包后，使用 `sudo ./infrascope/install.sh --dir /opt/infrascope --restart --port 8765` 自动同步程序、脚本、`VERSION` 与 `README.md`，**现有 `data/`、`reports/`、`config/` 与已有 `tools/` 会被自动保留**。
2. 若手动升级解压至新目录，请按需迁移旧目录中的 `data/`、`reports/`、`config/` 及 `profiles/`；旧版 `data/switches.json`（缺少 `protocol` 字段默认按 `ssh` 解析）均可无缝兼容，升级后执行一次「开始巡检」即可生成包含最新结构（如计算节点健康、交换机错包增量、本机虚机拓扑关联）的报告。

---

## 社区、安全与协议

- 安全策略与漏洞反馈：[SECURITY.md](SECURITY.md)
- 开发规范与贡献指南：[CONTRIBUTING.md](CONTRIBUTING.md)
- 版本更新日志：[CHANGELOG.md](CHANGELOG.md)
- 开源协议：[Apache License 2.0](LICENSE)
