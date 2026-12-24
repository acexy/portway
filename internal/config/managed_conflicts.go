package config

import (
	"fmt"
	"sort"
	"strings"

	"github.com/acexy/golang-toolkit/util/coll"

	"github.com/acexy/portway/internal/protocol"
)

type managedBindingOwner struct {
	clientID  string
	proxyName string
}

func validateManagedClientConflicts(
	clients map[string]ManagedClientConfig,
	mirrorPorts map[proxyPortKey]mirrorPortOwner,
) error {
	clientIDs := coll.MapKeys(clients)
	sort.Strings(clientIDs)

	ports := make(map[proxyPortKey]managedBindingOwner)
	httpDomains := make(map[string]managedBindingOwner)
	for _, clientID := range clientIDs {
		for _, proxy := range clients[clientID].Configuration.Proxies {
			owner := managedBindingOwner{
				clientID:  clientID,
				proxyName: proxy.Name,
			}
			switch proxy.Type {
			case protocol.ProxyTypeTCP, protocol.ProxyTypeUDP:
				key := proxyPortKey{proxyType: proxy.Type, port: proxy.Public.Port}
				if mirror, reserved := mirrorPorts[key]; reserved {
					if _, member := mirror.managedMembers[clientID]; !member {
						return fmt.Errorf("managed client %q proxy %q conflicts with mirror group %q", clientID, proxy.Name, mirror.name)
					}
					continue
				}
				if previous, exists := ports[key]; exists {
					return managedBindingConflict(
						strings.ToUpper(string(proxy.Type))+" remote port",
						fmt.Sprint(proxy.Public.Port),
						previous,
						owner,
					)
				}
				ports[key] = owner
			case protocol.ProxyTypeHTTP:
				if previous, exists := httpDomains[proxy.Public.Domain]; exists {
					return managedBindingConflict(
						"HTTP domain",
						proxy.Public.Domain,
						previous,
						owner,
					)
				}
				httpDomains[proxy.Public.Domain] = owner
			}
		}
	}
	return nil
}

func managedBindingConflict(
	resource string,
	value string,
	first managedBindingOwner,
	second managedBindingOwner,
) error {
	return fmt.Errorf(
		"managed %s %q is configured by client %q proxy %q and client %q proxy %q",
		resource,
		value,
		first.clientID,
		first.proxyName,
		second.clientID,
		second.proxyName,
	)
}
