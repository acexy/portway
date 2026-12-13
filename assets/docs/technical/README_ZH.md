# Portway 技术概览

## 从入口到目标

```text
Proxy 访问者                                  Forward 访问者
    |                                               |
    v                                               v
  +-----------------+     TCP 或 QUIC      +-----------------+
  |    portwayd     | <------------------> |     portway     |
  |   服务端入口    |   控制 + 数据链路     |   客户端入口    |
  +-----------------+                       +-----------------+
          |                                          |
          v                                          v
   Forward 目标                                Proxy 本地服务
```

`portway` 主动连接 `portwayd`。控制会话负责身份、配置、心跳、恢复与链路协调，业务数据走独立链路。
[连接模式](../modes/README_ZH.md)决定谁监听、谁连接目标。同一部署可以组合使用下列路径。

| 路径 | 流量单位与交付方式 |
|---|---|
| [TCP Proxy](../proxy/README_ZH.md) | 每个访问者连接一条双向字节流，支持半关闭。 |
| [UDP Proxy](../proxy/README_ZH.md) | 按来源建立关联，有界帧保留数据报边界，空闲后回收。 |
| [HTTP 与 HTTPS](../proxy/README_ZH.md) | 先检查来源 IP，再按域名和 `public.schemes` 路由，默认仅 HTTP。所选入口必须可用。HTTPS 在服务端按 SNI 终止 TLS，两个入口共享域名和容量，复用 HTTP 回源连接，支持流式响应及 HTTP/1.1 Upgrade。 |
| [镜像](../proxy-mirroring/README_ZH.md) | 分别向授权成员复制 TCP 或 UDP 输入，成员队列独立。仅 Primary 回复，其他回复丢弃，无历史回放或自动选主。 |
| [Forward](../forward/README_ZH.md) | 客户端监听 TCP 或 UDP，向服务端申请链路。服务端复核目标 IP 和端口授权后拨号。 |
| [VNet](../vnetwork/README_ZH.md) | 按受管 IPv4 地址和目标端口策略交付 IP 包，独立于 Proxy 和 Forward 的链路。 |

## 配置与会话

[认证模式](../authentication/README_ZH.md)决定声明来源。Shared 和 Governed 客户端整批提交 Proxy 和 Forward，任一越权或资源冲突都会拒绝整个集合。
Managed 由服务端[下发并确认配置](../reload/README_ZH.md)。新会话完成初始化后才具备恢复资格。初始化失败直接清理，恢复成功后旧连接不能重新取得资源。

## 传输与直连

- TCP 在同一监听地址区分控制和数据连接，每条连接独立完成 Token 认证和加密。
- QUIC 使用 TLS 1.3 与应用层 Token 认证，在一条连接上多路复用双向流。更换传输不改变业务协议。
- VNet 的服务端流量始终经过中继。客户端间先走中继，由服务端协调按局域网、互联网顺序探测。认证成功后新流可走独立 QUIC Datagram，每个数据报承载一个 IPv4 包。已有中继流保持原路径，直连失败按授权回退。启用 VNet 时须预留传输端口加一的 UDP 端口。

## 故障与部署边界

连接、队列和待建链路都有上限。取消会话会终止相关任务，阻塞 I/O 有截止时间，关闭操作可重复执行，优雅退出和会话恢复均有时间限制。
临时故障按退避重试。认证、证书校验、已识别的传输不匹配和永久协议错误会使客户端退出。

Portway 以独立服务端为部署单位，不提供共享集群状态、高可用编排、Web 控制台或动态插件。
部署时保留[主机和上游网络访问控制](../security/README_ZH.md)，通过[运维接口](../operations/README_ZH.md)观测运行状态。
