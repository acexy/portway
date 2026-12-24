package link

import (
	"time"

	systemlimits "github.com/acexy/portway/internal/limits"
	"github.com/acexy/portway/internal/protocol"
)

const (
	pendingTimeout      = 10 * time.Second
	maxPending          = 1024
	maxPendingPerClient = 128
	maxPendingPerProxy  = 64
	maxActive           = 4096
	maxActivePerClient  = systemlimits.HardMaxActiveLinksPerClient
	maxActivePerProxy   = 256
)

// SetIdleReclaimer installs the process HTTP pool owner. Reclamation never
// runs under the broker lock, since closing a pooled link returns its quota.
func (broker *Broker) SetIdleReclaimer(reclaim func(clientID string, available func() bool)) {
	broker.mutex.Lock()
	broker.reclaimIdle = reclaim
	broker.mutex.Unlock()
}

// Keep the captured target off the normal admission path.
func (broker *Broker) reclaimCapacity(target Target, limit capacityState, reclaim func(string, func() bool)) bool {
	clientID := target.ClientID
	if limit == capacityGlobal {
		clientID = ""
	}
	reclaim(clientID, func() bool {
		broker.mutex.Lock()
		defer broker.mutex.Unlock()
		return broker.capacityLocked(target) != limit
	})
	// Avoid generating credentials when no idle pool could free a slot.
	// The final insertion still needs its own check against concurrent offers.
	broker.mutex.Lock()
	defer broker.mutex.Unlock()
	return !broker.limitReachedLocked(target)
}

type capacityState uint8

const (
	capacityAvailable capacityState = iota
	capacityBlocked
	capacityClient
	capacityGlobal
)

func (broker *Broker) limitReachedLocked(target Target) bool {
	return broker.capacityLocked(target) != capacityAvailable
}

func (broker *Broker) capacityLocked(target Target) capacityState {
	pending := broker.pendingClients[target.ClientID]
	key := brokerBindingKey(target)
	binding := broker.pendingBindings[key]
	if broker.closed || len(broker.pending) >= maxPending || pending >= maxPendingPerClient ||
		binding >= maxPendingPerProxy || binding+broker.activeBindings[key] >= maxActivePerProxy {
		return capacityBlocked
	}
	total := pending + broker.activeClients[target.ClientID]
	if target.MaxActiveLinks > 0 {
		forwardPending := broker.forwardPendingByClient[target.ClientID]
		forward := forwardPending + broker.forwardActiveByClient[target.ClientID]
		if target.Direction == protocol.LinkDirectionForward {
			if forward >= target.MaxActiveLinks {
				return capacityBlocked
			}
		} else if total-forward >= target.MaxActiveLinks {
			// Idle HTTP links cannot free quota reserved by pending offers.
			if pending-forwardPending >= target.MaxActiveLinks {
				return capacityBlocked
			}
			return capacityClient
		}
	}
	if total >= maxActivePerClient {
		return capacityClient
	}
	if len(broker.pending)+len(broker.active) >= maxActive {
		return capacityGlobal
	}
	return capacityAvailable
}

func (broker *Broker) incrementPendingLocked(target Target) {
	if target.Direction == protocol.LinkDirectionForward {
		broker.forwardPending++
		broker.forwardPendingByClient[target.ClientID]++
	}
	broker.pendingClients[target.ClientID]++
	broker.pendingBindings[brokerBindingKey(target)]++
}

func (broker *Broker) decrementPendingLocked(target Target) {
	if target.Direction == protocol.LinkDirectionForward {
		broker.forwardPending--
		decrementBrokerCount(broker.forwardPendingByClient, target.ClientID)
	}
	decrementBrokerCount(broker.pendingClients, target.ClientID)
	decrementBrokerCount(broker.pendingBindings, brokerBindingKey(target))
}

func (broker *Broker) incrementActiveLocked(target Target) {
	if target.Direction == protocol.LinkDirectionForward {
		broker.forwardActive++
		broker.forwardActiveByClient[target.ClientID]++
	}
	broker.activeClients[target.ClientID]++
	broker.activeBindings[brokerBindingKey(target)]++
}

func (broker *Broker) decrementActiveLocked(target Target) {
	if target.Direction == protocol.LinkDirectionForward {
		broker.forwardActive--
		decrementBrokerCount(broker.forwardActiveByClient, target.ClientID)
	}
	decrementBrokerCount(broker.activeClients, target.ClientID)
	decrementBrokerCount(broker.activeBindings, brokerBindingKey(target))
}

type bindingKey struct {
	clientID string
	name     string
}

func brokerBindingKey(target Target) bindingKey {
	return bindingKey{target.ClientID, target.BindingName}
}

func decrementBrokerCount[K comparable](counts map[K]int, key K) {
	if counts[key] <= 1 {
		delete(counts, key)
		return
	}
	counts[key]--
}
