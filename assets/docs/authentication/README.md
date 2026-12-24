# Authentication and Configuration Control

Portway can serve trusted personal devices, independently operated clients, and
centrally managed nodes from the same server. Shared clients configure a Token
and may use an automatically generated ClientID. Governed and Managed clients
configure both the ClientID and Token from their server-owned record. The Token
selects exactly one authentication record and configuration-control mode; the
ClientID must then match before Session registration.

## Choosing a mode

| Mode | Best suited for | Client declares proxies and forwards | Server controls |
|---|---|---:|---|
| Shared Token | One operator controls the server and all clients | Yes | Global runtime limits |
| Governed | The server operator and client operators are different people | Yes, within an allowlist | Client identity, public endpoints, Forward targets and quotas |
| Managed | The server operator must define the complete client behavior | No | Client identity and all declarations |

All three modes may be enabled on one server. The client does not configure or
declare a mode. Within one server's effective authentication configuration, a
Token must be unique across Shared, Governed, and Managed records, so it selects
exactly one record. This constraint is not enforced across separate Portway
server instances.

Shared and Governed clients must declare at least one proxy or [forward](../forward/README.md). Either can be used alone. Both client and server reject a completely empty declaration. Managed clients must omit local `proxies` and `forwards`.

## Shared Token

Use Shared Token when one trusted operator controls the complete deployment,
or when a small group of equivalent clients can safely share one credential.

Server:

```yaml
authentication:
  shared_token: REPLACE_TOKEN
```

Client:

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

Shared clients declare their own proxies and forwards. The ClientID identifies
runtime resources. Every holder of the shared Token has the same permissions.
Choose a ClientID distinct from all Governed and Managed records, including
offline clients. See [reload behavior](../reload/README.md) before reserving
an ID already in use.

Choose another mode when clients belong to different people, require separate
revocation, or must receive different permissions.

## Governed clients

Use Governed mode when clients should remain free to select their local
services, while the server operator retains control over public exposure and
resource consumption.

Server:

```yaml
authentication:
  governed_clients_path: ./governed
```

Create `governed/customer-a.yaml`:

```yaml
authentication:
  client_id: customer-a
  token: REPLACE_TOKEN

permissions:
  proxies:
    tcp:
      port_ranges:
        - start: 20000
          end: 20999
    http:
      public_schemes: [https]
      domains: [app.customer-a.example.com, "*.customer-a.example.com"]
    limits:
      max_total: 20
      max_tcp: 10
      max_udp: 5
      max_http: 10
      max_active_links: 100
```

The file name is an operator-facing label and does not need to match
`client_id`. The client configures the matching ClientID, record Token, and its
desired proxies:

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

After Token proof, the server requires the declared ClientID to match the
identity bound to that Token before registering a Session. Empty or mismatched
identities are non-retryable authentication failures. The server then validates
the complete proxy set against the configured type, TCP/UDP port, HTTP domain,
proxy-count, and active-link limits. One denied declaration rejects the
complete update and closes the rejected control session; the server never
silently publishes a partial set.

Every protocol node present under `permissions.proxies` must have a non-empty rule:
TCP and UDP require at least one `port_ranges` entry. HTTP requires at
least one domain; omitted or empty `public_schemes` authorizes HTTP only.
Omitting a protocol node denies that protocol. Multiple ranges allow disjoint public port allocations without
granting the unused ports between them.

Omitted Governed limit fields use production-safe defaults: 20 total proxies,
10 TCP proxies, 5 UDP proxies, 10 HTTP proxies, and 100 pending or active
links. Explicit values must be greater than zero. Proxy limits have a compiled
hard maximum of 128 per client, and active links have a compiled hard maximum
of 512 per client. A per-type proxy limit cannot exceed `max_total`.

`permissions.proxies` controls public exposure. Forward targets have separate permissions. The server does not currently restrict the
client's private `local` endpoint, because those fields are not sent in
client proxy declarations.

## Managed clients

Use Managed mode for centrally administered nodes where the server must provide
all proxy and forward declarations.

Server:

```yaml
authentication:
  managed_clients_path: ./managed
```

Create `managed/internal-node.yaml`:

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
        port: 22022
```

The Managed client configures the matching ClientID and Token but must not
supply local declarations:

```yaml
authentication:
  client_id: internal-node
  token: REPLACE_TOKEN
```

The server supplies the complete configuration. Increase `configuration.revision` whenever proxies or forwards change. Clients cannot override server declarations.

The complete Managed proxy set may contain at most 128 TCP, UDP, and HTTP
entries combined. An oversized set prevents server startup. During hot reload,
it rejects the complete candidate, retains the previous snapshot, and logs the
validation failure without exposing credentials.

Managed HTTP domains must be unique. Only members of a valid [mirror group](../proxy-mirroring/README.md) can share a port within one protocol. TCP and UDP may use the same port number. Reservations persist while clients are offline, so Shared and Governed clients cannot claim them. Conflicts prevent startup or reject the entire reload.

Managed mode enforces behavior in the Portway protocol and official client. It
is not remote attestation and cannot make a client machine trustworthy if its
owner modifies the binary or operating environment.

## Running multiple modes together

The entries can be combined:

```yaml
authentication:
  shared_token: REPLACE_TOKEN
  governed_clients_path: ./governed
  managed_clients_path: ./managed
```

At startup and reload the server checks cross-directory ClientID uniqueness, Token uniqueness, permissions, quotas and resource conflicts. Successful authentication returns the mode and ClientID over the protected channel. Before rotating credentials, editing permissions or updating Managed declarations, check [reload and connection impact](../reload/README.md).

## Operational guidance

- A custom Token must contain more than 32 UTF-8 characters. Prefer the
  automatically generated 256-bit Base64URL value over a human-created string.
- Never reuse a Token across clients, modes, servers, or unrelated systems.
- Do not commit Tokens to version control or include them in command lines and
  logs.
- Give Governed clients the narrowest practical port, domain, and quota rules.
- Use atomic file replacement when updating authentication records.
- Treat authentication directories as sensitive server configuration.
- Keep ordinary network firewall and upstream access controls in place.

Complete annotated examples are available in
[`config/server.yaml`](../../../config/server.yaml),
[`config/governed/governed-client.yaml`](../../../config/governed/governed-client.yaml),
and
[`config/managed/managed-client.yaml`](../../../config/managed/managed-client.yaml).
