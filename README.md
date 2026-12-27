<p align="center">
  <img src="assets/portway-logo.png" width="180" alt="Portway logo">
</p>

<h1 align="center">Portway</h1>

<p align="center">
Publish a service behind NAT, reach a remote database, or connect your machines by private IP.
</p>

<p align="center"><strong>English</strong> · <a href="README_ZH.md">简体中文</a></p>

Portway is a lightweight tunneling tool. Run the client (`portway`) on a machine in your private
network and the server (`portwayd`) on a host the client can reach. The client opens an
authenticated, encrypted connection to the server, so it can operate behind NAT without a public IP.

## Connectivity modes

| Mode | Where does the application connect? | Example |
| --- | --- | --- |
| **Proxy** | A port or domain on the server | SSH into a home machine through a public server |
| **Forward** | A local port opened by the client | Use a database reachable only from the server’s network |
| **VNet** | The destination node’s private IPv4 address | SSH between managed machines on different networks |

You can use all three modes in the same deployment.

### Proxy · Publish a private service

A visitor connects to the server. Portway carries the traffic through the tunnel to a service
the client can reach. For example, the SSH setup below uses this path.

<img src="assets/diagrams/proxy.jpg" width="800" alt="An SSH client connects to the public server at 203.0.113.10:22022. Portway forwards the connection to 127.0.0.1:22 on the home machine, where successful login opens an SSH session.">

A standard Proxy publishes one service through a TCP/UDP port or an HTTP/HTTPS domain.
A mirror Proxy copies the same incoming TCP/UDP traffic to multiple Governed or Managed clients.
Only the designated Primary can reply to the visitor, so other members can inspect live traffic or
validate a replacement service. [Proxy mirroring guide](assets/docs/proxy-mirroring/README.md)

### Forward · Reach a service on the server’s network

Your application connects to a local port. The client forwards TCP or UDP traffic through the
tunnel, and the server connects to the target allowed by its IP, protocol, and port rules.
For example, a database tool on your laptop can use a remote PostgreSQL instance through localhost.

<img src="assets/diagrams/forward.jpg" width="800" alt="A SQL client sends a query through 127.0.0.1:15432. Portway forwards it to PostgreSQL at 10.20.1.15:5432 and carries the query result back.">

### VNet · Connect nodes by private IP

VNet gives the server and managed clients stable private IPv4 addresses. An application connects
to the destination’s private IP and port. Each destination controls which TCP and UDP ports it accepts.

<img src="assets/diagrams/vnet.jpg" width="800" alt="Client A (172.20.0.2) opens an SSH session on Client B at 172.20.0.3:22. Traffic initially uses the relay. New flows can use an authenticated direct QUIC path.">

Traffic between clients starts on the relay. Once the clients authenticate a direct QUIC path,
new flows use it. If the direct path fails, traffic falls back to the relay. Traffic to or from
the server always uses the relay.

## Why Portway

- **Purpose-built traffic models:** choose one-to-one publishing, controlled one-to-many mirroring,
  local forwarding, or policy-governed private networking without changing application protocols.
- **Secure by default:** every connection requires token authentication and encryption, with no plaintext downgrade.
- **Protocol fidelity:** preserves TCP streams and half-close, UDP datagram boundaries, and HTTP semantics.
- **Flexible transport:** use TCP or QUIC between the client and server.
- **Controlled access:** supports Shared, Governed, and Managed configuration models, source-IP
  deny lists, and server hot reload.
- **Reliable long-running operation:** bounded resources, session recovery, atomic configuration
  publication, and fail-closed reload behavior keep failures explicit and contained.

## Try it in five minutes

By default, `portwayd` listens on `0.0.0.0:7000` over TCP and `portway` connects to
`127.0.0.1:7000`. For a remote deployment, replace `SERVER_IP` below with the server’s address.
This example publishes the client’s SSH service (port `22`) on server port `22022`.

Create `server.yaml` on the server:

```yaml
transport:
  type: tcp
  listen_address: 0.0.0.0:7000

authentication:
  shared:
    enabled: true
    token: REPLACE_WITH_SAME_RANDOM_TOKEN_OVER_32_CHARS
```

Create `client.yaml` on the client:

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

Replace the example token with the same cryptographically secure random value on both sides.
Run each command from the directory containing its configuration file. Start the server first.

```bash
portwayd run  # reads ./server.yaml
portway run   # reads ./client.yaml
```

The client's SSH service is now available at `SERVER_IP:22022`.

See [Installation and quick start](assets/docs/getting-started/README.md) for Forward, VNet,
HTTP/HTTPS, UDP, and QUIC setup. The fully annotated templates are the
[client configuration](config/client.yaml) and [server configuration](config/server.yaml).

## Install

On macOS and Linux, install the client and server separately from the
[Acexy Homebrew Tap](https://github.com/acexy/homebrew-tap):

```bash
brew install acexy/tap/portway
brew install acexy/tap/portwayd
```

Release archives for supported platforms are also available from GitHub Releases. Windows amd64
archives include the officially signed Wintun component required by VNet.

## Documentation

**Start here**

- [Installation, commands, and quick start](assets/docs/getting-started/README.md)
- [Choose a connectivity mode](assets/docs/modes/README.md)
- [Complete client configuration](config/client.yaml) and [complete server configuration](config/server.yaml)

**Connectivity guides**

- [Proxy: publish client-side services](assets/docs/proxy/README.md)
- [Proxy mirroring: copy TCP and UDP input to multiple clients](assets/docs/proxy-mirroring/README.md)
- [Forward: reach server-side networks](assets/docs/forward/README.md)
- [VNet: connect managed nodes](assets/docs/vnetwork/README.md)

**Access control and security**

- [Authentication and configuration control](assets/docs/authentication/README.md)
- [Security](assets/docs/security/README.md)

**Operations**

- [Operational endpoints](assets/docs/operations/README.md)
- [Server configuration reload](assets/docs/reload/README.md)

**Project reference**

- [Technical overview](assets/docs/technical/README.md)
- [Future](assets/docs/future/README.md)

## License

Copyright 2026 Acexy.

Portway is licensed under the [Apache License 2.0](LICENSE). See [NOTICE](NOTICE) for attribution.
