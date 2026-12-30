package registry

import (
	"context"
	"errors"
	"net"
	"sync"
	"time"

	"github.com/acexy/portway/internal/control"
	"github.com/acexy/portway/internal/link"
	"github.com/acexy/portway/internal/protocol"
	"github.com/acexy/portway/internal/proxy/mirror"
	proxytcp "github.com/acexy/portway/internal/proxy/tcp"
)

func (manager *Registry) openVisitor(
	endpoint *proxytcp.Endpoint,
	binding *tcpProxyBinding,
	visitor net.Conn,
) {
	if !manager.logger.DebugEnabled() {
		_, err := manager.admitTCPVisitor(endpoint, binding,
			func(string) { visitor.Close() },
			func(ctx context.Context, _ string, stream net.Conn) error {
				_, err := proxytcp.Forward(ctx, visitor, stream)
				return err
			},
		)
		if err != nil {
			visitor.Close()
		}
		return
	}
	startedAt := time.Now()
	remoteAddress := visitor.RemoteAddr().String()
	localAddress := visitor.LocalAddr().String()
	visitorLogger := manager.logger.WithComponent("proxy_tcp").WithFields(map[string]any{
		"client_id":      binding.clientID,
		"session_id":     binding.sessionID,
		"proxy_name":     binding.declaration.Name,
		"proxy_type":     protocol.ProxyTypeTCP,
		"remote_address": remoteAddress,
		"local_address":  localAddress,
	})
	var finishOnce sync.Once
	finish := func(
		linkID string,
		result string,
		reason string,
		streamStarted bool,
		setupDuration time.Duration,
		forwardResult proxytcp.ForwardResult,
		forwardError error,
	) {
		finishOnce.Do(func() {
			fields := map[string]any{
				"event":                   "tcp_visitor_closed",
				"result":                  result,
				"stream_started":          streamStarted,
				"visitor_to_client_bytes": forwardResult.LeftToRightBytes,
				"client_to_visitor_bytes": forwardResult.RightToLeftBytes,
				"duration_ms":             time.Since(startedAt).Milliseconds(),
			}
			if result != "completed" {
				fields["reason"] = reason
			}
			if streamStarted {
				fields["setup_ms"] = setupDuration.Milliseconds()
				delete(fields, "stream_started")
			}
			if linkID != "" {
				fields["link_id"] = linkID
			}
			if forwardError != nil {
				fields["error_code"] = reason
				fields["error"] = forwardError
			}
			visitorLogger.DebugWithFields("TCP access completed", fields)
		})
	}

	linkID, err := manager.admitTCPVisitor(endpoint, binding,
		func(cancelledLinkID string) {
			visitor.Close()
			finish(cancelledLinkID, "cancelled", "link_cancelled", false, 0, proxytcp.ForwardResult{}, nil)
		},
		func(ctx context.Context, activeLinkID string, stream net.Conn) error {
			setupDuration := time.Since(startedAt)
			if visitorLogger.TraceEnabled() {
				visitorLogger.TraceWithFields("TCP stream started", map[string]any{
					"event":   "tcp_stream_started",
					"link_id": activeLinkID,
				})
			}
			forwardResult, forwardError := proxytcp.Forward(ctx, visitor, stream)
			result := "completed"
			reason := "stream_closed"
			if forwardError != nil {
				result = "failed"
				reason = proxytcp.CloseReason(ctx, forwardError)
			}
			finish(activeLinkID, result, reason, true, setupDuration, forwardResult, forwardError)
			return forwardError
		},
	)
	if errors.Is(err, errInactiveTCPBinding) {
		manager.logger.WithComponent("proxy_tcp").DebugWithFields(
			"TCP visitor rejected",
			map[string]any{
				"event":          "tcp_visitor_rejected",
				"client_id":      binding.clientID,
				"proxy_name":     binding.declaration.Name,
				"proxy_type":     protocol.ProxyTypeTCP,
				"remote_address": remoteAddress,
				"local_address":  localAddress,
				"reason":         "proxy_inactive",
			},
		)
		visitor.Close()
		return
	}
	if visitorLogger.TraceEnabled() {
		visitorLogger.TraceWithFields("TCP visitor accepted", map[string]any{
			"event":  "tcp_visitor_accepted",
			"result": "accepted",
		})
	}
	if err != nil {
		visitor.Close()
		finish(linkID, "failed", tcpLinkRequestFailureReason(err), false, 0, proxytcp.ForwardResult{}, err)
	}
}

var errInactiveTCPBinding = errors.New("inactive TCP binding")

func (manager *Registry) admitTCPVisitor(endpoint *proxytcp.Endpoint, binding *tcpProxyBinding, onCancel func(string), forward link.StreamHandler) (string, error) {
	manager.mutex.Lock()
	defer manager.mutex.Unlock()
	state := manager.clients[binding.clientID]
	if manager.closed || state == nil || !state.active || state.writer == nil ||
		state.sessionID != binding.sessionID || manager.endpoints[binding.declaration.RemotePort] != endpoint ||
		manager.endpointBindings[binding.declaration.RemotePort] != binding || state.tcpProxies[binding.declaration.Name] != binding {
		return "", errInactiveTCPBinding
	}
	// Publish the pending link before a binding replacement can cancel its links.
	// ServeStreamAsync reserves under the broker lock and sends outside this call.
	return manager.linkBroker.ServeStreamAsync(link.Target{
		ClientID: binding.clientID, SessionID: binding.sessionID,
		BindingName: binding.declaration.Name, TrafficType: link.TrafficTypeTCP,
		BindingID: binding.bindingID, Writer: state.writer,
		Authentication: state.authentication, MaxActiveLinks: state.maxActiveLinks,
	}, onCancel, forward)
}

func tcpLinkRequestFailureReason(err error) string {
	if errors.Is(err, link.ErrCapacityReached) {
		return "capacity_exceeded"
	}
	return "link_request_failed"
}

// The endpoint's accept task calls this after closing the failed listener.
// Registry shutdown may be joining that task while holding registrationMutex.
func (manager *Registry) retireFailedTCPEndpoint(port uint16, endpoint *proxytcp.Endpoint) {
	manager.mutex.Lock()
	if manager.endpoints[port] != endpoint {
		manager.mutex.Unlock()
		return
	}
	// Close must also join cleanup after this endpoint leaves the registry.
	manager.endpointRetirements.Add(1)
	defer manager.endpointRetirements.Done()
	delete(manager.endpoints, port)
	var retired []*tcpProxyBinding
	if binding := manager.endpointBindings[port]; binding != nil {
		retired = append(retired, binding)
		delete(manager.endpointBindings, port)
	}
	var sessions []*mirror.TCPSession
	if group := manager.tcpMirrorGroups[port]; group != nil && group.tcpEndpoint == endpoint {
		for _, binding := range group.tcpMembers {
			retired = append(retired, binding)
		}
		for session := range group.tcpSessions {
			sessions = append(sessions, session)
		}
		// A fresh group identity also fences delayed visitor and member callbacks.
		manager.tcpMirrorGroups[port] = &mirrorGroup{
			port: port, mode: group.mode, configuration: group.configuration,
			tcpMembers:  make(map[string]*tcpProxyBinding),
			tcpSessions: make(map[*mirror.TCPSession]struct{}),
		}
	}
	var owners []*control.Writer
	for _, binding := range retired {
		state := manager.clients[binding.clientID]
		if state != nil && state.tcpProxies[binding.declaration.Name] == binding {
			delete(state.tcpProxies, binding.declaration.Name)
			if state.sessionID == binding.sessionID && state.writer != nil {
				owners = append(owners, state.writer)
			}
		}
	}
	manager.mutex.Unlock()
	// Capture the exact writer before unlocking so a replacement is never closed.
	for _, writer := range owners {
		_ = writer.Close()
	}

	for _, session := range sessions {
		session.Cancel()
	}
	for _, binding := range retired {
		manager.linkBroker.CancelBinding(binding.bindingID)
	}
}
