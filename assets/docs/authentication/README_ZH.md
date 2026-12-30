# 多模式认证与配置控制

Portway 可以在同一个服务端上同时管理自有设备、由不同人员操作的客户端以及
完全由服务端集中配置的节点。Shared 客户端配置 Token，并可使用自动生成的
ClientID；Governed 和 Managed 客户端同时配置服务端记录中的 ClientID 与
Token。Token 唯一选择认证记录和配置控制模式，ClientID 匹配后才能注册 Session。

## 如何选择模式

| 模式 | 适用场景 | 客户端声明 Proxy 和 Forward | 服务端控制范围 |
|---|---|---:|---|
| Shared Token | 服务端和全部客户端由同一可信操作者管理 | 是 | 全局运行限制 |
| Governed | 服务端和客户端由不同人员管理 | 是，但必须位于授权范围内 | 客户端身份、公网入口、Forward 目标和配额 |
| Managed | 服务端必须定义客户端完整行为 | 否 | 客户端身份和完整声明 |

三种模式可以在同一个服务端同时启用。客户端不配置也不声明模式。在同一个服务端
的有效认证配置中，Token 必须在 Shared、Governed、Managed 三种模式之间唯一，
因此一个 Token 只能关联其中一条认证记录。这个约束不跨不同 Portway 服务端实例
执行。

Shared 和 Governed 至少声明一个 Proxy 或 [Forward](../forward/README_ZH.md)，可以只使用其中一种。客户端和服务端都会拒绝两者同时为空的声明。Managed 客户端不得在本地声明 `proxies` 或 `forwards`。

## Shared Token

Shared 默认关闭。未启用任何认证来源时，所有客户端均无法认证。服务端设置 `authentication.shared.enabled` 为 `true` 后才会接受 Shared 客户端。启用时若省略 `token` 或将其设为空字符串，服务端会在启动时生成随机值并且只输出一次。请在重启前把它保存到 `authentication.shared.token`。只使用独立认证目录时可省略整个 `shared` 节点。

当一个可信操作者控制完整部署，或者少量地位相同的客户端可以安全共享凭据时，
使用 Shared Token。

服务端：

```yaml
authentication:
  shared:
    enabled: true
    token: REPLACE_TOKEN
```

客户端：

```yaml
authentication:
  token: REPLACE_TOKEN

proxies:
  - name: ssh
    type: tcp
    local:
      ip: 127.0.0.1
      port: 22
    public:
      port: 22022
```

Shared 客户端自行声明完整的 Proxy 和 Forward 集合，ClientID 用于标识运行时资源。
所有持有共享 Token 的客户端具有相同权限。Shared 客户端必须避开所有 Governed 和
Managed 记录的 ClientID，即使对应客户端已离线。为在用 ID 新增独立身份前，请先查看
[热加载的影响范围](../reload/README_ZH.md)。

如果客户端由不同人员管理、需要单独吊销或者需要不同权限，应选择其他模式。

## Governed 客户端

当客户端可以自行选择本地服务，但服务端操作者必须控制公网暴露范围和资源消耗
时，使用 Governed 模式。

服务端：

```yaml
authentication:
  governed_clients_dir: ./governed
proxies:
  http:
    listeners:
      https:
        listen_address: ":443"
        certificates:
          - domains:
              - "*.customer-a.example.com"
            cert_file: ./certs/customer-a.crt
            key_file: ./certs/customer-a.key
```

创建 `governed/customer-a.yaml`：

```yaml
authentication:
  client_id: customer-a
  token: REPLACE_TOKEN

permissions:
  proxies:
    tcp:
      - "20000-20999"
    http:
      schemes: [https]
      domains: [app.customer-a.example.com, "*.customer-a.example.com"]
    limits:
      max_total: 20
      max_tcp: 10
      max_udp: 5
      max_http: 10
      max_links: 100
```

文件名只是面向操作者的标签，不要求与 `client_id` 一致。客户端配置匹配的
ClientID、该记录的 Token 和期望代理：

```yaml
authentication:
  client_id: customer-a
  token: REPLACE_TOKEN

proxies:
  - name: app
    type: http
    local:
      ip: 127.0.0.1
      port: 8080
    public:
      schemes:
        - https
      domain: app.customer-a.example.com
```

Token Proof 通过后，服务端必须在注册 Session 前确认客户端声明的 ClientID
与该 Token 绑定的身份完全一致。ClientID 为空或不匹配属于不可重试认证失败。
随后服务端按照代理类型、TCP/UDP 端口、HTTP 域名、代理数量和活动 Link 限制
校验完整代理集合。任意一项越权都会拒绝整批更新并关闭被拒绝的控制会话，
服务端不会静默发布部分代理。

`permissions.proxies` 中存在的每种协议节点都必须配置非空规则：TCP 和 UDP 至少包含
一个端口或区间，HTTP 至少包含一个域名；`schemes` 留空或
省略时默认只授权 HTTP。省略协议节点即禁止该协议。配置多个区间可以
分配互不连续的公网端口段，而不必授权这些区间之间原本不应开放的端口。

Governed 的代理总数默认为 20、TCP 代理 10、UDP
代理 5、HTTP 代理 10，以及 Pending 与 Active Link 合计 100。显式配置值必须
大于零。每客户端代理数量的程序硬上限为 128，Pending 和 Active Link 合计的程序硬上限为
512；显式设置的各类型代理上限不得超过 `max_total`。省略的类型上限随较低的总上限自动收紧。

`max_links` 按方向分别计算正在建立和已建立的 Link 总数。省略 `permissions` 时不授予任何权限。

`permissions.proxies` 约束公网暴露范围，Forward 目标由独立权限控制。客户端代理声明不会发送 `local`，因此服务端
不能限制客户端实际访问的私网目标。

## Managed 客户端

Governed 通过 `permissions.forwards.rules` 授予 Forward 权限，省略时禁止 Forward。Managed 通过 `restrictions.forwards.rules` 收紧服务端声明的目标，省略时仍受全局 `forwards.rules` 约束。只修改限制无需增加 `configuration.revision`。

对于必须由服务端提供完整 Proxy 和 Forward 配置的集中管理节点，使用 Managed 模式。

服务端：

```yaml
authentication:
  managed_clients_dir: ./managed
```

创建 `managed/internal-node.yaml`：

```yaml
authentication:
  client_id: internal-node
  token: REPLACE_TOKEN

configuration:
  revision: 1
  proxies:
    - name: ssh
      type: tcp
      local:
        ip: 127.0.0.1
        port: 22
      public:
        port: 22222
```

Managed 客户端配置匹配的 ClientID 和 Token，不配置本地声明：

```yaml
authentication:
  client_id: internal-node
  token: REPLACE_TOKEN
```

服务端下发完整配置。修改 Proxy 或 Forward 时必须递增 `configuration.revision`。客户端不能覆盖服务端声明。

Managed 完整代理集合最多包含 128 个 TCP、UDP 和 HTTP 代理。超过硬上限会阻止
服务端启动；热加载时会拒绝整个候选配置、保留上一份有效快照，并记录不包含凭证
的明确校验错误。

Managed HTTP 域名全局唯一。同协议端口仅可由符合[镜像规则](../proxy-mirroring/README_ZH.md)的成员共享。TCP 与 UDP 可使用相同数字端口。客户端离线时保留资源，Shared 或 Governed 不能抢占。冲突会阻止启动或导致整批热加载被拒绝。

Managed 模式约束的是 Portway 协议和官方客户端行为。它不是远程证明；如果客户端
所有者修改二进制程序或操作环境，服务端无法据此保证客户端主机本身可信。

## 同时运行多种模式

三个入口可以组合：

```yaml
authentication:
  shared:
    enabled: true
    token: REPLACE_TOKEN
  governed_clients_dir: ./governed
  managed_clients_dir: ./managed
```

服务端在启动和热加载时检查跨目录 ClientID 唯一性、Token 唯一性、权限、配额和资源冲突。认证通过后通过加密通道返回模式和 ClientID。轮换凭据、调整权限和更新 Managed 配置前，参阅[热加载与连接中断范围](../reload/README_ZH.md)。

## 运维建议

- 自定义 Token 必须包含大于 32 个 UTF-8 字符；推荐使用自动生成的 256-bit
  Base64URL 随机值，不要使用人工构造字符串。
- 不要在客户端、模式、服务端或其他系统之间复用 Token。
- 不要把 Token 提交到版本控制，也不要放入命令行或日志。
- 为 Governed 客户端配置满足业务需求的最小端口、域名和配额范围。
- 更新认证记录时使用原子文件替换。
- 将认证目录视为服务端敏感配置。
- 继续使用操作系统防火墙、云安全组和上游访问控制。

完整注释示例见
[`config/zh/server.yaml`](../../../config/zh/server.yaml)、
[`config/zh/governed/governed-client.yaml`](../../../config/zh/governed/governed-client.yaml)
和
[`config/zh/managed/managed-client.yaml`](../../../config/zh/managed/managed-client.yaml)。
