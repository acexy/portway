# Server Configuration Reload

Portway reloads authentication, authorization, and server-managed client
configuration without restarting `portwayd`. Reloading is fail-closed and
generation-based: a complete candidate is validated before any runtime state
changes.

## What is watched

`portwayd run` watches `server.yaml` in the directory where you started the server.
`portwayd run FILE` watches the specified file. In both cases, the server scans
the main file and any configured authentication directories every three seconds.

The server scans only regular `*.yaml` files directly inside `authentication.governed_clients_dir`
and `authentication.managed_clients_dir`. It rejects symbolic links.
Resolve these directories using the [configuration file path rules](../getting-started/README.md#commands-and-configuration-files).

## Atomic candidate behavior

The server normally compares the SHA-256 digest of the configuration sources
with the digest recorded when it loaded the active configuration. If they match,
the server skips parsing YAML and building a candidate.

If the digests differ or the comparison fails, the server attempts to load the
main file and all Governed and Managed records as a single candidate. If a reload
fails, the next scan retries the full load without this preliminary comparison.

```text
read all sources
→ strictly decode YAML
→ apply defaults and hard limits
→ validate cross-file identity and resource rules
→ compare with the effective generation
→ atomically publish
```

The candidate is all-or-nothing. If one newly added client file is valid and a
second file is invalid, neither file is published. The previous generation,
sessions, listeners, bindings, and proxy behavior remain active.

Shared access requires `authentication.shared.enabled` to be `true`. Reload reuses a token generated at startup. Switching from disabled access or an explicit token to automatic generation requires a restart. To enable Shared during reload, set `authentication.shared.token` as well. Removing an authentication directory never enables Shared access.

## Which changes require a restart?

| When changes take effect | Server settings |
|---|---|
| Online | `log_level`, explicit Shared Token, authentication directories and records, client permissions and quotas, Managed declarations, [mirror groups](../proxy-mirroring/README.md), [Forward](../forward/README.md) rules, switch and UDP parameters |
| Conditional | [VNet](../vnetwork/README.md) reloads online except for changes to the effective `virtual_network.delivery_mode`. With HTTPS running, `proxies.http.listeners.https.certificates` entries, paths and contents can change together. Invalid certificates leave the previous set in use. |
| Restart | `transport.*` (including QUIC certificates), `proxies.bind_ip`, `proxies.http.timeouts.*`, `proxies.http.limits.*`, `proxies.http.listeners.http.listen_address`, `proxies.http.listeners.https.listen_address`, `proxies.udp.*`, `security.*` and `operations.*`. |

A `restart_required` error rejects the entire update. Deny-list contents [refresh separately](../security/README.md).
Restart `portway` after editing its local YAML. Reconnecting does not reread the file.

## Which connections are interrupted?

- Rotating the Shared Token revokes all Shared sessions. Changing an individual Token or Governed permissions revokes only that client's sessions, including recovery state, bindings, pending tickets and active links.
- Adding a Governed or Managed record reserves its ClientID. A Shared session using that ID loses its connection and recovery state. Other Shared sessions stay online if their Token is unchanged.
- Turning off `forwards.enabled` stops Forward listeners and connections. Declarations, permissions, control sessions and proxies remain in place. Clients connecting while disabled also stay online and log `forward_disabled`. Re-enabling restores authorized listeners in the same session.
- Managed declaration changes roll out independently to each client. Offline clients get the latest configuration when they connect.

## Managed rollout

Increase `configuration.revision` whenever proxies or forwards change, even when restoring previous content. Reusing a revision with different content is rejected.

1. The client validates and stages the whole configuration. The server prepares Forward authorization results and pauses new Proxy traffic.
2. The client releases old listeners, binds new addresses, switches local Proxy targets and reports the configuration applied. Forward traffic still waits.
3. The server prepares public endpoints, commits proxies and forwards together and sends `managed_config_committed`. The client checks the revision and digest before processing Forward traffic.

Expect a possible brief interruption. A failure after releasing an address closes the session without restoring old listeners.
If a valid configuration hits a busy local port, the client releases candidate resources and reconnects with backoff until it succeeds or stops. Hello alone does not reset backoff.
Invalid configuration or protocol messages stop the client.

## Validation and logs

Common reasons for rejecting a candidate include:

- malformed YAML, unknown fields, or missing required fields;
- short or duplicate Tokens;
- duplicate or invalid ClientIDs;
- invalid Governed rules or quotas;
- invalid Managed local targets, domains, ports, or proxy counts;
- duplicate Managed HTTP domains or same-protocol port conflicts outside a valid mirror group;
- a new Managed reservation conflicting with an active binding;
- changes to restart-required fields.

Failure logs include an actionable error, stable `error_code`, and the current
generation. Tokens and raw authentication payloads are never logged. The same
unchanged failure is logged once instead of every scan; a later successful
candidate emits recovery and applied events.

## Safe update workflow

Update configuration files atomically:

1. create a temporary file on the same filesystem;
2. write and close the complete YAML;
3. set its ownership and permissions;
4. rename it over the destination.

Replacing several files individually can publish an intermediate combination. Make sure each step is safe to apply.

For field examples, see [`config/server.yaml`](../../../config/server.yaml),
[`config/governed/governed-client.yaml`](../../../config/governed/governed-client.yaml),
and
[`config/managed/managed-client.yaml`](../../../config/managed/managed-client.yaml).
