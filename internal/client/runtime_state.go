package client

import (
	"time"

	"github.com/acexy/portway/internal/config"
	"github.com/acexy/portway/internal/control"
	"github.com/acexy/portway/internal/logging"
	"github.com/acexy/portway/internal/protocol"
	"github.com/acexy/portway/internal/transport"
)

// A new authenticated session starts with no Managed revision, even after reconnect.
type controlSession struct {
	hello          protocol.ServerHello
	logger         *logging.Logger
	writer         *control.Writer
	transport      transport.ClientSession
	proxies        []config.ProxyConfig
	managedStatus  protocol.ManagedConfigStatus
	pending        *pendingManagedConfiguration
	forwards       *forwardManager
	links          *linkManager
	vnet           *clientVNetManager
	peerNegotiated bool
	commitTimeout  <-chan time.Time
}

// Only the control loop mutates the session snapshot. Link workers consult
// the link manager's synchronized index instead of reading this slice.
func (session *controlSession) publishManagedProxies(proxies []config.ProxyConfig, status protocol.ManagedConfigStatus) {
	session.proxies = proxies
	session.managedStatus = status
	if session.links != nil {
		session.links.updateProxies(proxies)
	}
}

func (session *controlSession) closeForwards() {
	if session.pending != nil {
		session.pending.close()
	}
	if session.forwards != nil {
		session.forwards.close()
	}
}
