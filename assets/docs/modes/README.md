# Choose a connectivity mode

Portway provides three independent connectivity modes. Choose them by where the
entry point and destination live; a deployment may use more than one mode.

| Need | Mode | Entry point | Destination |
| --- | --- | --- | --- |
| Publish one private service | [Proxy](../proxy/README.md) | Public `portwayd` port or domain | Service reachable from `portway` |
| Copy public TCP/UDP input to controlled consumers | [Mirror Proxy](../proxy-mirroring/README.md) | Public `portwayd` port | Several client services; one Primary replies |
| Use a remote private service through a local port | [Forward](../forward/README.md) | Local `portway` listener | Approved service reachable from `portwayd` |
| Connect managed nodes by stable private IPv4 address | [VNet](../vnetwork/README.md) | Virtual address on each node | Server or Managed client |

Mirroring is a Proxy delivery option. Once you know the traffic direction, choose [who controls declarations](../authentication/README.md) and [how the client connects to the server](../technical/README.md). VNet client nodes require Managed identity.
