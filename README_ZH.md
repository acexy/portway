<p align="center">
  <img src="assets/portway-logo.png" width="180" alt="Portway logo">
</p>

<h1 align="center">Portway</h1>

<p align="center">
发布 NAT 后的服务，访问远端数据库，或用私有 IP 连接分散在不同网络的机器。
</p>

<p align="center"><a href="README.md">English</a> · <strong>简体中文</strong></p>

Portway 是一个轻量的隧道工具。在内网机器上运行客户端 `portway`，在客户端可达的主机上运行服务端
`portwayd`。客户端主动向服务端建立经过认证的加密连接，因此即使位于 NAT 后、没有公网 IP，也能使用 Portway。

## 连接模式

| 模式 | 应用连接哪里 | 使用场景 |
| --- | --- | --- |
| **Proxy** | 服务端的端口或域名 | 通过公网服务器 SSH 登录家里的机器 |
| **Forward** | 客户端打开的本地端口 | 使用只有服务端所在网络才能访问的数据库 |
| **VNet** | 目标节点的私有 IPv4 地址 | 在不同网络的受管机器之间使用 SSH |

同一套部署可以同时使用这三种模式。

### Proxy · 发布内网服务

访问者连接服务端，流量经隧道到达客户端，再由客户端转给它能访问的服务。下文的 SSH 快速体验就使用这条路径。

<img src="assets/diagrams/proxy.jpg" width="800" alt="SSH 客户端连接公网入口 203.0.113.10:22022，经隧道访问家中机器的 127.0.0.1:22，登录成功后获得 SSH 会话。">

普通 Proxy 通过一个 TCP/UDP 端口或 HTTP/HTTPS 域名发布一个服务。镜像 Proxy 将同一份 TCP/UDP
入站流量复制给多个 Governed 或 Managed 客户端。只有指定的 Primary 能向访问者回复，其他成员可以观测
线上流量，或用它验证待上线的服务。[镜像 Proxy 指南](assets/docs/proxy-mirroring/README_ZH.md)

### Forward · 访问服务端所在网络的服务

应用连接本地端口，客户端把 TCP 或 UDP 流量送入隧道，服务端再连接其 IP、协议和端口规则允许的目标。
例如，笔记本上的数据库工具可以通过本机端口访问远端内网的 PostgreSQL。

<img src="assets/diagrams/forward.jpg" width="800" alt="数据库工具通过本机的 127.0.0.1:15432 发起查询。Portway 将请求转发到 10.20.1.15:5432 的 PostgreSQL，再把查询结果传回。">

### VNet · 用私有 IP 连接节点

服务端和受管客户端各有稳定的私有 IPv4 地址。应用直接连接目标节点的私有 IP 和端口，每个目标节点都可以限制允许访问的 TCP 和 UDP 端口。

<img src="assets/diagrams/vnet.jpg" width="800" alt="客户端 A（172.20.0.2）连接客户端 B 的 172.20.0.3:22，登录后获得 SSH 会话。流量先经服务端中继，直连认证成功后新的连接可走 QUIC。">

客户端之间的流量先经服务端中继。两端完成 QUIC 直连认证后，新的流才走直连；直连失效时回退到中继。
以服务端为源或目标的流量始终走中继。

## 为什么选择 Portway

- **流量模型明确：** 可按需求选择一对一发布、受控的一对多镜像、本地转发或策略约束的
  私网互联，而不改变应用协议。
- **安全默认：** 所有连接都需要 Token 认证并加密，不提供明文降级。
- **协议完整：** 保留 TCP 字节流与半关闭、UDP 数据报边界和 HTTP 请求语义。
- **连接灵活：** 客户端与服务端之间可选择 TCP 或 QUIC Transport。
- **策略可控：** 支持 Shared、Governed、Managed 三种配置控制方式，以及来源 IP
  拒绝列表和服务端热加载。
- **适合长期运行：** 资源有界、会话可恢复、配置原子发布，热加载故障关闭，使异常保持
  明确且局部化。

## 5 分钟体验

默认使用 TCP，`portwayd` 监听 `0.0.0.0:7000`，`portway` 连接 `127.0.0.1:7000`。跨主机部署时，将下方的 `SERVER_IP` 换成服务端地址。本例把客户端的 SSH 服务（端口 `22`）发布到服务端的 `22022` 端口。

在服务端创建 `server.yaml`：

```yaml
transport:
  type: tcp
  listen_address: 0.0.0.0:7000

authentication:
  shared:
    enabled: true
    token: REPLACE_WITH_SAME_RANDOM_TOKEN_OVER_32_CHARS
```

在客户端创建 `client.yaml`：

```yaml
transport:
  type: tcp
  server_address: SERVER_IP:7000

authentication:
  token: REPLACE_WITH_SAME_RANDOM_TOKEN_OVER_32_CHARS

proxies:
  - name: ssh
    type: tcp
    local:
      ip: 127.0.0.1
      port: 22
    public:
      port: 22022
```

请将示例 Token 替换为双方相同的密码学安全随机值。在两端各自的配置文件所在目录运行对应命令，先启动服务端。

```bash
portwayd run  # 读取 ./server.yaml
portway run   # 读取 ./client.yaml
```

现在可以通过 `SERVER_IP:22022` 访问客户端的 SSH 服务。

Forward、VNet、HTTP/HTTPS、UDP 和 QUIC 的配置方式见
[安装与快速开始](assets/docs/getting-started/README_ZH.md)。完整注释模板见
[客户端配置](config/zh/client.yaml)和[服务端配置](config/zh/server.yaml)。

## 安装

macOS 和 Linux 可以通过 [Acexy Homebrew Tap](https://github.com/acexy/homebrew-tap)
分别安装客户端和服务端：

```bash
brew install acexy/tap/portway
brew install acexy/tap/portwayd
```

也可以从 GitHub Releases 下载对应平台的发布包。Windows amd64 发布包已包含 VNet
所需的官方签名 Wintun 组件。

## 文档

**从这里开始**

- [安装、命令与快速开始](assets/docs/getting-started/README_ZH.md)
- [选择连接模式](assets/docs/modes/README_ZH.md)
- [完整客户端配置](config/zh/client.yaml)与[完整服务端配置](config/zh/server.yaml)

**连接能力**

- [Proxy：发布客户端侧服务](assets/docs/proxy/README_ZH.md)
- [Proxy 镜像：将 TCP/UDP 输入复制给多个客户端](assets/docs/proxy-mirroring/README_ZH.md)
- [Forward：访问服务端侧网络](assets/docs/forward/README_ZH.md)
- [VNet：连接受管节点](assets/docs/vnetwork/README_ZH.md)

**访问控制与安全**

- [多模式认证与配置控制](assets/docs/authentication/README_ZH.md)
- [安全性](assets/docs/security/README_ZH.md)

**运行维护**

- [运维接口](assets/docs/operations/README_ZH.md)
- [服务端配置热加载](assets/docs/reload/README_ZH.md)

**项目参考**

- [技术概览](assets/docs/technical/README_ZH.md)
- [未来计划](assets/docs/future/README_ZH.md)

## 许可证

Copyright 2026 Acexy.

Portway 基于 [Apache License 2.0](LICENSE) 许可。有关归属信息，请参阅 [NOTICE](NOTICE)。
