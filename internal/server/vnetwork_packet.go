package server

import (
	"errors"
	"net"
	"time"

	"github.com/acexy/portway/internal/protocol"
	"github.com/acexy/portway/internal/vnet"
	packetdata "github.com/acexy/portway/internal/vnet/packet"
	"github.com/acexy/portway/internal/vnet/system"
	"github.com/acexy/portway/internal/vnet/userspace"
)

func (runtime *serverVNetRuntime) routeClientPacket(clientID, sessionID string, generation uint64, packet []byte) error {
	// Keep the session check and flow admission atomic with RemoveClient.
	runtime.mutex.RLock()
	session, exists := runtime.sessions[clientID]
	if !exists || session.suspended || session.sessionID != sessionID || session.poolGeneration != generation {
		runtime.mutex.RUnlock()
		return net.ErrClosed
	}
	destination, err := runtime.router.RouteClientPacket(clientID, packet, time.Now())
	runtime.mutex.RUnlock()
	if err != nil {
		if errors.Is(err, packetdata.ErrInvalidPacket) {
			return err
		}
		return nil
	}
	if destination.Kind == vnet.DestinationClient && destination.ClientID != clientID {
		runtime.offerPeer(clientID, destination.ClientID)
	}
	// Destination failure must never tear down the source pool.
	_ = runtime.dispatch(destination, packet)
	return nil
}

func (runtime *serverVNetRuntime) readDevice(device system.Device) {
	buffer := make([]byte, system.MTU)
	for {
		length, err := device.ReadPacket(buffer)
		if err != nil {
			runtime.mutex.Lock()
			var userspaceTCP *userspace.UserspaceTCP
			current := runtime.device == device
			if current {
				runtime.device = nil
				userspaceTCP = runtime.userspaceTCP
				runtime.userspaceTCP = nil
			}
			runtime.mutex.Unlock()
			if current && runtime.context.Err() == nil {
				runtime.logger.Error("VNet device reader stopped", err)
			}
			if userspaceTCP != nil {
				_ = userspaceTCP.Close()
			}
			_ = device.Close()
			return
		}
		// Observation and routing borrow this buffer until dispatch returns.
		// Enqueue takes its own copy only after the destination admits the packet.
		_ = runtime.routeServerPacket(device, buffer[:length], true)
	}
}

func (runtime *serverVNetRuntime) routeServerPacket(device system.Device, packet []byte, fromHost bool) error {
	runtime.mutex.RLock()
	// A migrating device keeps its reader, but cannot create new flow authority.
	if runtime.device != device || runtime.assignmentStateLocked() != protocol.VNetStateEnabled {
		runtime.mutex.RUnlock()
		return vnet.ErrTargetUnavailable
	}
	if fromHost && runtime.userspaceTCP != nil && !runtime.userspaceTCP.ObserveHostPacket(packet) {
		runtime.mutex.RUnlock()
		return vnet.ErrFlowRejected
	}
	destination, err := runtime.router.RouteServerPacket(packet, time.Now())
	runtime.mutex.RUnlock()
	if err != nil {
		return err
	}
	return runtime.dispatch(destination, packet)
}

func (runtime *serverVNetRuntime) dispatch(destination vnet.Destination, packet []byte) error {
	if !runtime.router.IsCurrent(destination) {
		return vnet.ErrFlowRejected
	}
	if destination.Kind == vnet.DestinationServer {
		runtime.mutex.RLock()
		device := runtime.device
		userspaceTCP := runtime.userspaceTCP
		ready := runtime.assignmentStateLocked() == protocol.VNetStateEnabled
		runtime.mutex.RUnlock()
		if !ready || !runtime.router.IsCurrent(destination) {
			return vnet.ErrTargetUnavailable
		}
		if userspaceTCP != nil && userspaceTCP.Handle(packet) {
			return nil
		}
		runtime.deviceWrite.Lock()
		defer runtime.deviceWrite.Unlock()
		runtime.mutex.RLock()
		current := runtime.device == device && runtime.router.IsCurrent(destination)
		runtime.mutex.RUnlock()
		if !current {
			return vnet.ErrFlowRejected
		}
		written, err := device.WritePacket(packet)
		if err == nil && written != len(packet) {
			err = errors.New("short VNet device write")
		}
		return err
	}
	pool, exists := runtime.broker.Active(destination.ClientID)
	if !exists {
		return vnet.ErrTargetUnavailable
	}
	return pool.Enqueue(packet, destination.ChannelIndex, func() bool {
		runtime.mutex.RLock()
		session := runtime.sessions[destination.ClientID]
		current := pool.MatchesSession(session.sessionID, session.poolGeneration)
		runtime.mutex.RUnlock()
		return current && runtime.router.IsCurrent(destination)
	})
}
