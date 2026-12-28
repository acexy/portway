# 服务端配置热加载

Portway 可以在不重启 `portwayd` 的情况下更新认证、授权和服务端托管的客户端
配置。热加载采用 fail-closed 和配置代际机制：完整候选通过全部校验后，运行时
状态才会发生变化。

## 监听范围

`portwayd run` 默认监视启动时工作目录中的 `server.yaml`。`portwayd run FILE` 监视指定的文件。
无论是否指定文件，服务端每 3 秒扫描一次主配置文件和已配置的认证目录。

服务端只扫描 `authentication.governed_clients_dir` 和 `authentication.managed_clients_dir`
目录第一层的普通 `*.yaml` 文件，拒绝符号链接。相对目录遵循[配置文件路径规则](../getting-started/README_ZH.md#命令与配置文件)。

## 完整候选与原子发布

服务端通常先计算配置来源的 SHA-256 摘要。如果与加载当前生效配置时记录的摘要一致，
服务端就跳过 YAML 解析和候选配置构建。

摘要不同或无法完成比较时，服务端会尝试完整加载主配置和全部 Governed、Managed
记录，构建一个候选配置。如果热加载失败，下一次扫描会跳过上述比较，直接重试完整加载。

```text
读取全部来源
→ 严格解析 YAML
→ 应用默认值和硬上限
→ 校验跨文件身份及资源规则
→ 与当前有效代际比较
→ 原子发布
```

候选只能全部成功或全部失败。如果同时新增两个客户端文件，其中一份正确、另一份
错误，两份都不会发布。服务端继续使用上一代配置，现有 Session、Listener、
Binding 和代理行为均保持不变。

Shared 仅在 `authentication.shared.enabled` 为 `true` 时启用。启动时生成的凭据可在热加载时复用。由禁用或显式凭据切换为自动生成需要重启。要在线启用 Shared，请同时提供 `authentication.shared.token`。移除独立认证目录不会自动启用 Shared。

## 哪些修改需要重启

| 生效方式 | 服务端配置 |
|---|---|
| 在线更新 | `log_level`、显式 Shared Token、认证目录路径和内容、客户端权限与配额、Managed 声明、[镜像组](../proxy-mirroring/README_ZH.md)、[Forward](../forward/README_ZH.md) 规则、开关和 UDP 参数 |
| 有条件更新 | [VNet](../vnetwork/README_ZH.md) 可在线更新，但切换有效 `virtual_network.delivery_mode` 需要重启。已启用 HTTPS 时，可整体替换 `proxies.http.listeners.https.certificates` 的条目、路径和证书内容。校验失败会保留旧证书集合。 |
| 重启 | `transport.*`（含 QUIC 证书）、`proxies.bind_ip`、`proxies.http.timeouts.*`、`proxies.http.limits.*`、`proxies.http.listeners.http.listen_address`、`proxies.http.listeners.https.listen_address`、`proxies.udp.*`、`security.*`、`operations.*`。 |

出现 `restart_required` 时，整批修改均未生效。拒绝列表文件的内容可[独立更新](../security/README_ZH.md)。
修改 `portway` 本地 YAML 后需要重启客户端，重连不会重读文件。

## 哪些连接会中断

- 更换 Shared Token 会吊销全部 Shared 会话。独立 Token 或 Governed 权限变化只吊销对应客户端，包括恢复状态、绑定、待用票据和活动链路。
- 新增 Governed 或 Managed 记录会保留其 ClientID。占用该 ID 的 Shared 会话会断开并失去恢复资格。Shared Token 不变时，其他 Shared 会话继续运行。
- 关闭 `forwards.enabled` 会断开 Forward 流量并停止监听，保留声明、权限、控制会话和 Proxy。关闭期间连接的客户端也保持在线，并记录 `forward_disabled`。重新开启时在原会话中恢复仍获授权的监听。
- 仅修改 Managed 声明时，各客户端独立切换。离线客户端下次连接时获取最新配置。

## Managed 在线切换

修改 Proxy 或 Forward 时递增 `configuration.revision`，即使恢复以前的内容也须使用更大的值。同版本不同内容会被拒绝。

1. 客户端校验并暂存完整配置。服务端准备 Forward 授权结果并暂停新 Proxy 访问。
2. 客户端释放旧监听，绑定新地址，切换本地 Proxy 目标并报告已应用。此时 Forward 还不处理流量。
3. 服务端准备公网入口，统一提交 Proxy 和 Forward，发出 `managed_config_committed`。客户端核对版本和摘要后才开始处理 Forward 流量。

切换期间可能短暂中断。地址已释放后切换失败会关闭该会话，旧监听不会自动恢复。
合法配置遇到本地端口占用时，客户端会清理候选并退避重连，直到成功或进程停止。仅完成 Hello 不会重置退避。
配置或协议非法时客户端退出。

## 校验失败与日志

常见失败原因包括：

- YAML 格式错误、未知字段或缺少必填字段；
- Token 太短或全局重复；
- ClientID 非法或重复；
- Governed 规则或配额非法；
- Managed 本地目标、域名、端口或代理数量非法；
- Managed HTTP 域名重复，或同协议端口冲突且不符合镜像组规则；
- 新增 Managed 预留资源与活动 Binding 冲突；
- 修改了必须重启的字段。

失败日志包含可操作原因、稳定 `error_code` 和当前 generation，不记录 Token
或原始认证内容。相同错误只记录一次，不会每次扫描重复刷屏；后续候选成功时
会记录恢复和应用事件。

## 安全更新方式

建议使用原子文件替换：

1. 在相同文件系统创建临时文件；
2. 写入并关闭完整 YAML；
3. 设置所有者和权限；
4. 使用 rename 覆盖目标文件。

逐个替换多个文件时，每个中间组合都可能被扫描并发布。确保每一步都能安全生效。

中文完整示例见
[`config/zh/server.yaml`](../../../config/zh/server.yaml)、
[`config/zh/governed/governed-client.yaml`](../../../config/zh/governed/governed-client.yaml)
和
[`config/zh/managed/managed-client.yaml`](../../../config/zh/managed/managed-client.yaml)。
