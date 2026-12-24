package server

import (
	"context"
	"encoding/binary"
	"errors"
	"net"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/acexy/portway/internal/authentication"
	"github.com/acexy/portway/internal/config"
	"github.com/acexy/portway/internal/control"
	"github.com/acexy/portway/internal/logging"
	"github.com/acexy/portway/internal/protocol"
	"github.com/acexy/portway/internal/transport"
	"github.com/acexy/portway/internal/vnet"
	"github.com/acexy/portway/internal/vnet/system"
)

func TestVNetDestinationFailureDoesNotFailSource(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		configuration := config.DefaultServer().VirtualNetwork
		configuration.Enabled = true
		configuration.PacketChannels = 1
		configuration.Nodes = []config.VNetNodeConfig{
			{ClientID: "source", IP: "172.20.0.2"},
			{ClientID: "target", IP: "172.20.0.3", Ports: config.VNetPortPermissions{
				TCP: config.ForwardPortPermission{PortRanges: []config.PortRange{{Start: 80, End: 80}}},
			}},
		}
		runtime := newServerVNetRuntime(t.Context(), logging.New("test"), configuration, newBlockingVNetDevice())
		defer runtime.Close()
		for _, node := range configuration.Nodes {
			runtime.attach(node.ClientID, node.ClientID, 1, authentication.Context{}, control.NewWriter(discardConnection{}), false)
			if err := runtime.assign(node.ClientID, node.ClientID); err != nil {
				t.Fatal(err)
			}
		}
		source := runtime.sessions["source"]
		target := runtime.sessions["target"]
		runtime.router.ActivateClient("source")
		packet := make([]byte, 40)
		packet[0], packet[9], packet[32], packet[33] = 0x45, 6, 0x50, 2
		binary.BigEndian.PutUint16(packet[2:4], 40)
		copy(packet[12:16], []byte{172, 20, 0, 2})
		copy(packet[16:20], []byte{172, 20, 0, 3})
		binary.BigEndian.PutUint16(packet[20:22], 50000)
		binary.BigEndian.PutUint16(packet[22:24], 80)
		if err := runtime.routeClientPacket("source", source.sessionID, source.poolGeneration, packet); err != nil {
			t.Fatalf("offline target failed source: %v", err)
		}
		if active := runtime.router.Statistics().Active; active != 0 {
			t.Fatalf("offline destination reserved %d flows", active)
		}
		spec := vnet.PoolSpec{ClientID: "target", SessionID: target.sessionID, VirtualIP: "172.20.0.3",
			PoolGeneration: target.poolGeneration, ChannelCount: 1, MTU: system.MTU, WriteTimeout: 20 * time.Millisecond}
		offers, err := runtime.broker.Prepare(spec, time.Minute)
		if err != nil {
			t.Fatal(err)
		}
		connection, peer := net.Pipe()
		defer peer.Close()
		bound := make(chan error, 1)
		go func() {
			bound <- runtime.bind(t.Context(), transport.Inbound{Stream: testStream{connection}}, protocol.BindVNetChannel{
				ClientID: spec.ClientID, SessionID: spec.SessionID, VirtualIP: spec.VirtualIP,
				PoolGeneration: target.poolGeneration, ChannelCount: 1, Ticket: offers[0].Ticket,
			}, func() {}, nil)
		}()
		if reply, err := protocol.ReadControl(peer); err != nil || reply.Type != protocol.MessageVNetBindResult {
			t.Fatalf("target binding: %s, %v", reply.Type, err)
		}
		synctest.Wait()
		if err := runtime.routeClientPacket("source", source.sessionID, source.poolGeneration, packet); err != nil {
			t.Fatalf("blocked target failed source: %v", err)
		}
		if runtime.router.Statistics().Active != 1 {
			t.Fatal("completed pool did not activate the target")
		}
		select {
		case <-bound:
		case <-time.After(time.Second):
			t.Fatal("blocked target pool was not closed")
		}
		synctest.Wait()
		if runtime.router.Statistics().Active != 1 {
			t.Fatal("pool replacement lost the session's flow")
		}
		runtime.detach("target", target.sessionID)
		if runtime.router.Statistics().Active != 0 {
			t.Fatal("detached session retained its flow")
		}
	})
}

func TestVNetHeartbeatSuspensionInvalidatesPoolAndResumesOnce(t *testing.T) {
	configuration := config.DefaultServer().VirtualNetwork
	configuration.Nodes = []config.VNetNodeConfig{{ClientID: "client", IP: "172.20.0.2"}}
	runtime := newServerVNetRuntime(t.Context(), logging.New("test"), configuration, nil)
	defer runtime.Close()
	runtime.attach("client", "session", 1, authentication.Context{}, control.NewWriter(discardConnection{}), false)
	if err := runtime.assign("client", "session"); err != nil {
		t.Fatal(err)
	}
	old := runtime.sessions["client"].poolGeneration
	_, err := runtime.broker.Prepare(vnet.PoolSpec{
		ClientID: "client", SessionID: "session", VirtualIP: "172.20.0.2",
		PoolGeneration: old, ChannelCount: 1, MTU: 1150, WriteTimeout: time.Second,
	}, time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	active := false
	isActive := func(string, string) bool { return active }
	runtime.suspend("client", "session", isActive)
	if runtime.broker.Statistics().Pending != 0 || runtime.poolIsCurrent("client", "session", old) {
		t.Fatal("suspension did not revoke old channels")
	}
	if err := runtime.routeClientPacket("client", "session", old, nil); !errors.Is(err, net.ErrClosed) {
		t.Fatalf("retired pool reached the router: %v", err)
	}
	if err := runtime.assign("client", "session"); err != nil || runtime.sessions["client"].poolGeneration != 0 {
		t.Fatal("late assignment revived suspended channels")
	}
	active = true
	if err := runtime.resume("client", "session"); err != nil {
		t.Fatal(err)
	}
	next := runtime.sessions["client"].poolGeneration
	runtime.suspend("client", "session", isActive)
	runtime.suspend("client", "older", isActive)
	if err := runtime.resume("client", "session"); err != nil || next <= old || !runtime.poolIsCurrent("client", "session", next) {
		t.Fatal("late suspension replaced a recovered generation")
	}
}

func TestVNetDelayedStatusDoesNotRejectControlSession(t *testing.T) {
	runtime := &serverVNetRuntime{sessions: map[string]serverVNetSession{
		"client": {sessionID: "session", poolGeneration: 2, configGeneration: 2, writer: control.NewWriter(discardConnection{})},
	}}
	for _, state := range []protocol.VNetState{protocol.VNetStateReady, protocol.VNetStateFailed} {
		if err := runtime.activate("client", "session", protocol.VNetStatus{
			State: state, PoolGeneration: 1, ConfigGeneration: 1,
		}); err != nil {
			t.Fatalf("delayed %s rejected current session: %v", state, err)
		}
	}
}
func TestVNetSessionReplacementRetiresOnlyOldGeneration(t *testing.T) {
	for _, order := range []string{"attach-first", "detach-first"} {
		t.Run(order, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				runtime := newServerVNetRuntime(t.Context(), logging.New("test"), config.DefaultServer().VirtualNetwork, nil)
				defer runtime.Close()
				key, first, second := peerPairKey("source", "target")
				previous := &serverVNetPeerPair{firstID: first, secondID: second, active: true, generation: 1}
				writer := control.NewWriter(discardConnection{})
				finished := make(chan struct{})
				_, cancel := context.WithCancel(t.Context())
				runtime.mutex.Lock()
				runtime.sessions["source"] = serverVNetSession{
					sessionID: "old", poolGeneration: 1, lifecycleMutex: &sync.Mutex{},
					peerNotifier: &vnetPeerNotifier{cancel: cancel, done: finished, writer: writer},
				}
				runtime.storePeerPairLocked(key, previous)
				runtime.mutex.Unlock()
				detached := make(chan struct{})
				detach := func() {
					runtime.detach("source", "old")
					close(detached)
				}
				if order == "detach-first" {
					go detach()
					synctest.Wait()
				}
				runtime.attach("source", "new", 2, authentication.Context{}, writer, true)
				if previous.active || len(runtime.peerPairs) != 0 || len(runtime.peerCounts) != 0 {
					t.Fatal("old peer or quota survived replacement")
				}
				if err := runtime.routeClientPacket("source", "old", 1, nil); !errors.Is(err, net.ErrClosed) {
					t.Fatalf("retired pool admitted a packet: %v", err)
				}
				next := &serverVNetPeerPair{firstID: first, secondID: second, active: true, generation: 2}
				runtime.mutex.Lock()
				runtime.storePeerPairLocked(key, next)
				runtime.mutex.Unlock()
				close(finished)
				if order == "attach-first" {
					detach()
				}
				<-detached
				if runtime.sessions["source"].sessionID != "new" || runtime.peerPairs[key] != next ||
					!next.active || runtime.peerCounts[first] != 1 || runtime.peerCounts[second] != 1 {
					t.Fatal("delayed detach affected the replacement session")
				}
			})
		})
	}
}
