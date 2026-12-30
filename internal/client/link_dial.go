package client

import (
	"context"
	"errors"
	"net"
	"strconv"
	"sync"

	"github.com/acexy/portway/internal/config"
	"github.com/acexy/portway/internal/protocol"
	"github.com/acexy/portway/internal/transport"
)

type proxyDialResult struct {
	dataConnection  transport.Stream
	localConnection net.Conn
	transportError  error
	localError      error
	failure         protocol.LinkErrorCode
	cancel          context.CancelFunc
}

// dialProxyConnections joins both dial tasks before returning. Failed attempts
// close every connection they acquired; successful connections belong to the caller.
// The caller must defer result.cancel until the link ends, even on failure.
func (manager *linkManager) dialProxyConnections(
	ctx context.Context,
	proxyType protocol.ProxyType,
	local config.EndpointConfig,
) proxyDialResult {
	dialContext, cancelDial := context.WithCancel(ctx)
	result := proxyDialResult{cancel: cancelDial}
	// Each dial owns its result fields until the join. Either failure cancels its peer.
	var streamDial sync.WaitGroup
	streamDial.Go(func() {
		result.dataConnection, result.transportError = manager.transport.OpenDataStream(dialContext)
		if result.transportError != nil {
			cancelDial()
		}
	})
	localContext, cancelLocal := context.WithTimeout(dialContext, localDialTimeout)
	address := net.JoinHostPort(local.IP, strconv.Itoa(int(local.Port)))
	result.localConnection, result.localError = (&net.Dialer{}).DialContext(localContext, string(proxyType), address)
	cancelLocal()
	if result.localError != nil {
		cancelDial()
	}
	streamDial.Wait()
	if result.transportError != nil || result.localError != nil ||
		result.dataConnection == nil || result.localConnection == nil {
		if result.dataConnection != nil {
			result.dataConnection.Close()
		}
		if result.localConnection != nil {
			result.localConnection.Close()
		}
		result.dataConnection = nil
		result.localConnection = nil
		result.failure = classifyLinkDialFailure(ctx, result.transportError, result.localError)
	}
	return result
}

func classifyLinkDialFailure(
	ctx context.Context,
	transportError error,
	localError error,
) protocol.LinkErrorCode {
	if ctx.Err() != nil {
		return protocol.LinkErrorCancelled
	}
	if localError != nil && !errors.Is(localError, context.Canceled) {
		return protocol.LinkErrorLocalDialFailed
	}
	if transportError != nil && !errors.Is(transportError, context.Canceled) {
		return protocol.LinkErrorTransportFailed
	}
	if localError != nil {
		return protocol.LinkErrorLocalDialFailed
	}
	return protocol.LinkErrorTransportFailed
}
