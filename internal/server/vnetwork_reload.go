package server

import (
	"sync"

	"github.com/acexy/portway/internal/config"
	"github.com/acexy/portway/internal/protocol"
	"github.com/acexy/portway/internal/vnet/system"
)

func validateVNetConfigurationTransition(
	current config.VirtualNetworkConfig,
	candidate config.VirtualNetworkConfig,
) error {
	if config.EffectiveVNetNetworkMode(current) != config.EffectiveVNetNetworkMode(candidate) {
		return restartRequiredError{field: "virtual_network.delivery_mode"}
	}
	return nil
}

func (runtime *serverVNetRuntime) applyConfiguration(configuration config.VirtualNetworkConfig, generation uint64) {
	peerPolicies := indexPeerPolicies(configuration)
	runtime.mutex.Lock()
	if runtime.router != nil {
		// One policy pass retires every revoked flow, including overlapping address migrations.
		if err := runtime.router.ApplyPolicy(configuration); err != nil {
			runtime.mutex.Unlock()
			runtime.logger.Error("failed to publish VNet routing policy", err)
			return
		}
	}
	previous := runtime.configuration
	runtime.configuration = configuration
	runtime.peerPolicies = peerPolicies
	runtime.configGeneration.Store(generation)
	device := runtime.device
	userspaceTCP := runtime.userspaceTCP
	networkChanged := previous.CIDR != configuration.CIDR || previous.ServerIP != configuration.ServerIP
	canMigrateDevice := configuration.Enabled && networkChanged && device != nil &&
		system.NetworkMigrationSupported(device)
	if !configuration.Enabled || networkChanged {
		if runtime.prepareCancel != nil {
			runtime.prepareCancel()
		}
		runtime.device = nil
		runtime.userspaceTCP = nil
	}
	sessions := runtime.sessionSnapshotsLocked()
	changed := sessions[:0]
	for _, session := range sessions {
		if vnetAssignmentChanged(previous, configuration, session.clientID) {
			current := runtime.sessions[session.clientID]
			current.retireAssignment()
			runtime.sessions[session.clientID] = current
			changed = append(changed, session)
		}
	}
	// Retire direct and relay authority together, before any blocking resource cleanup.
	runtime.revokePeersLocked("", "configuration_changed")
	peerListenAddress := runtime.peerListenAddress
	runtime.mutex.Unlock()
	for _, session := range changed {
		runtime.broker.Remove(session.clientID, session.sessionID)
	}
	if previous.Enabled && !configuration.Enabled {
		runtime.stopPeerCoordinator()
	}
	if !previous.Enabled && configuration.Enabled {
		if err := runtime.startPeerCoordinator(peerListenAddress); err != nil {
			runtime.logger.Warn("VNet P2P UDP port is unavailable; relay remains active", err)
		}
	}
	if device != nil && (!configuration.Enabled || networkChanged) && !canMigrateDevice {
		_ = device.Close()
	}
	if userspaceTCP != nil && (!configuration.Enabled || networkChanged) {
		_ = userspaceTCP.Close()
	}
	var notifications sync.WaitGroup
	for _, session := range changed {
		notifications.Go(func() {
			runtime.updateSessionConfiguration(session, previous, configuration, generation)
		})
	}
	notifications.Wait()
	migrationStarted := false
	if configuration.Enabled && canMigrateDevice {
		migrationStarted = runtime.migrateRuntimeDevice(device, previous, configuration)
		if !migrationStarted {
			_ = device.Close()
		}
	}
	if configuration.Enabled && !runtime.deviceReady() && !migrationStarted {
		runtime.prepareRuntimeDevice(configuration)
	}
}

func vnetAssignmentChanged(previous, configuration config.VirtualNetworkConfig, clientID string) bool {
	oldNode, oldExists := config.VNetNode(previous, clientID)
	newNode, newExists := config.VNetNode(configuration, clientID)
	return previous.Enabled != configuration.Enabled || previous.PacketChannels != configuration.PacketChannels ||
		previous.CIDR != configuration.CIDR || previous.ServerIP != configuration.ServerIP ||
		oldExists != newExists || oldNode.IP != newNode.IP
}

func (runtime *serverVNetRuntime) updateSessionConfiguration(
	session serverVNetSessionSnapshot,
	previous, configuration config.VirtualNetworkConfig,
	generation uint64,
) {
	clientID := session.clientID
	unlock := runtime.lockSession(clientID, session.sessionID)
	defer unlock()
	runtime.mutex.RLock()
	current := runtime.sessions[clientID]
	runtime.mutex.RUnlock()
	if current.sessionID != session.sessionID {
		return
	}
	oldNode, oldExists := config.VNetNode(previous, clientID)
	newNode, newExists := config.VNetNode(configuration, clientID)
	reason := protocol.VNetDeactivatePolicyChanged
	if previous.Enabled && !configuration.Enabled {
		reason = protocol.VNetDeactivateDisabled
	} else if oldExists && !newExists {
		reason = protocol.VNetDeactivateNodeRemoved
	}
	if previous.Enabled || oldExists || oldNode.IP != newNode.IP {
		if err := session.writer.Write(protocol.MessageVNetDeactivate, protocol.VNetDeactivate{
			ConfigGeneration: generation, Reason: reason,
		}); err != nil {
			_ = session.writer.Close()
			return
		}
	}
	// A Ready handler already in progress at publication may have prepared tickets.
	runtime.broker.Remove(clientID, session.sessionID)
	if newExists {
		if err := runtime.assignLocked(clientID, session.sessionID); err != nil {
			_ = session.writer.Close()
		}
	}
}
