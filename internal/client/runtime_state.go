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
	helloReceived   time.Time
	hello           protocol.ServerHello
	logger          *logging.Logger
	writer          *control.Writer
	transport       transport.ClientSession
	proxies         []config.ProxyConfig
	managedStatus   protocol.ManagedConfigStatus
	managedBindings []protocol.ForwardResult
	pending         *pendingManagedConfiguration
	forwards        *forwardManager
	links           *linkManager
	vnet            *clientVNetManager
	peerNegotiated  bool
	commitTimeout   <-chan time.Time
}

// Translate a server expiry once on receipt. This is a local resource bound;
// the server independently enforces the original ticket deadline.
func (session *controlSession) localExpiry(expires int64, lifetime time.Duration) int64 {
	if expires <= 0 {
		return expires
	}
	now := time.Now()
	serverNow := time.UnixMilli(session.hello.ServerTimeUnixMS).Add(now.Sub(session.helloReceived))
	return now.Add(min(lifetime, time.UnixMilli(expires).Sub(serverNow))).UnixMilli()
}

// Only the control loop mutates the session snapshot. Each Link takes a copy
// of its selected proxy before starting its asynchronous dial.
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
