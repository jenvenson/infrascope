# 安全策略 (Security Policy)

## 支持的版本

| 版本 | 安全更新支持 |
| :--- | :--- |
| `v1.0.x` | 是 |

## 安全设计原则

InfraScope 在设计上遵循以下安全红线：

1. **纯只读诊断**：采集宿主机、RAID/磁盘、GPU、KVM、容器及接入交换机（SSH PTY / SNMP v2c）状态时，不安装内核模块或持久化探针，不修改系统与设备配置。
2. **零第三方 Go 模块依赖**：仅依赖 Go 标准库，消除第三方依赖供应链投毒风险。
3. **默认回环监听与反代建议**：服务端默认仅绑定 `127.0.0.1:8765`；生产环境应通过 Nginx/HTTPS 反向代理、受控 VPN 或 `INFRASCOPE_ALLOWED_CIDRS` 进行网络边界隔离，切勿将 HTTP 端口直接暴露至公网。配置 `INFRASCOPE_ALLOWED_CIDRS` 且经反代访问时，来源判定基于代理写入的 `X-Forwarded-For` / `X-Real-IP`，仅当 TCP 对端是回环地址或 `INFRASCOPE_TRUSTED_PROXIES` 登记的代理时才采信；非可信对端伪造的转发头不会生效。
4. **认证与多集群隔离**：
   - 全 API 强制检验 `Authorization: Bearer <token>`（恒定时间比对，至少 24 字符）。
   - 多集群代理接口 `/api/cluster-proxy/<id>/api/...` 仅转发至已登记在 `data/clusters.json` 的集群 ID，远端令牌仅以 `0600` 权限持久化于主控节点，绝不回传浏览器，并自动拦截云主机元数据 SSRF 地址。
   - 第三方便携诊断工具受属主（`root`）及权限校验（禁止组/其他写权限 `go-w`）保护。
5. **SSH 主机密钥校验（TOFU）**：连接计算节点、虚拟网关与交换机时使用 `StrictHostKeyChecking=accept-new`，首次连接将主机公钥记录至专用文件 `data/ssh_known_hosts`，此后公钥变化即拒绝连接并在「故障诊断」提示高风险，防止中间人窃取交换机口令。设备重装或更换主机密钥后，核实无误再执行 `ssh-keygen -R '<主机>' -f <安装目录>/data/ssh_known_hosts`（非 22 端口写作 `'[<主机>]:<端口>'`）清除旧记录。如需预置可信公钥，可提前写入该文件。

## 安全漏洞上报

如果您发现了安全漏洞、权限绕过或凭据泄漏隐患，请**勿直接在公开 Issue 中披露利用细节**，建议通过仓库的 **GitHub Security Advisories（Private vulnerability reporting）** 或联系维护者私密沟通。

请在报告中包含：
- 受影响的版本号及目标操作系统架构
- 复现步骤或最小 PoC
- 潜在影响评估及修复建议（如有）

我们会在收到报告后尽快核实、评估并在发布安全补丁后致谢。
