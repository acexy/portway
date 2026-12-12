# Portway Technical Overview

## From entry point to destination

```text
Proxy visitors                                  Forward visitors
      |                                                |
      v                                                v
  +-----------------+        TCP or QUIC        +-----------------+
  |    portwayd     | <-----------------------> |     portway     |
  | server endpoint |    control + data links   | client endpoint |
  +-----------------+                           +-----------------+
          |                                              |
          v                                              v
Forward targets                              Proxy local services
```

`portway` connects to `portwayd`. A control session coordinates identity, configuration, heartbeats, recovery and link setup. Separate links carry traffic.
[Connectivity modes](../modes/README.md) determine which side listens and which side connects to the destination. One deployment can combine these paths.

| Path | How traffic is delivered |
|---|---|
| [TCP Proxy](../proxy/README.md) | One bidirectional byte stream per visitor connection, with half-close support. |
| [UDP Proxy](../proxy/README.md) | An association per source preserves datagram boundaries in bounded frames and expires when idle. |
| [HTTP and HTTPS](../proxy/README.md) | Source IP checks precede domain and `public.schemes` routing. HTTP is the default. Selected listeners must exist. The server terminates HTTPS with SNI. Both listeners share domains and capacity, reuse HTTP backend connections and support streaming and HTTP/1.1 Upgrade. |
| [Mirroring](../proxy-mirroring/README.md) | Copies TCP or UDP input to authorized members with separate queues. Only the Primary replies. Other responses are discarded. There is no replay or automatic election. |
| [Forward](../forward/README.md) | The client listens for TCP or UDP and requests a link. The server rechecks the destination IP and port before dialing. |
| [VNet](../vnetwork/README.md) | Managed IPv4 addresses and destination port policies govern packet delivery independently of Proxy and Forward links. |

## Configuration and sessions

[Authentication mode](../authentication/README.md) determines who supplies declarations. Shared and Governed clients submit proxies and forwards together. A denied rule or resource conflict rejects the entire set.
For Managed clients, the server [delivers and confirms configuration](../reload/README.md). Only initialized sessions qualify for recovery. Failed new sessions are removed. Old connections cannot reclaim resources after recovery.

## Transport and direct paths

- TCP uses one listener for distinct control and data connections. Each connection authenticates with a Token and uses authenticated encryption.
- QUIC uses TLS 1.3 and application Token authentication to multiplex bidirectional streams on one connection. Transport choice preserves application protocols.
- VNet traffic to the server always uses relay. Clients start on relay while the server coordinates LAN probes followed by internet probes. After authentication, new flows can use separate QUIC Datagrams carrying one IPv4 packet each. Existing relay flows stay on relay. Failed direct paths fall back subject to authorization. Reserve the UDP port one above the transport port when enabling VNet.

## Failure and deployment boundaries

Connections, queues and pending links have limits. Session cancellation stops related tasks. Blocking I/O has deadlines, close operations are idempotent, and graceful shutdown and recovery have bounded windows.
Transient failures trigger retries with backoff. Authentication failures, certificate validation errors, known transport mismatches and permanent protocol errors stop the client.

Portway runs as an independent server without shared cluster state, high-availability orchestration, a web dashboard or dynamic plugins.
Keep [host and upstream access controls](../security/README.md) in place and use the [operations endpoints](../operations/README.md) to monitor the service.
