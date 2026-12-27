package registry

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"time"

	"github.com/acexy/portway/internal/control"
	"github.com/acexy/portway/internal/link"
	"github.com/acexy/portway/internal/protocol"
	proxyhttp "github.com/acexy/portway/internal/proxy/http"
)

func (manager *Registry) newHTTPBinding(
	clientID string,
	sessionID string,
	declaration protocol.ProxyDeclaration,
) (*httpProxyBinding, error) {
	bindingID, err := control.NewID()
	if err != nil {
		return nil, err
	}
	binding := &httpProxyBinding{
		manager: manager, clientID: clientID, sessionID: sessionID,
		bindingID: bindingID, declaration: declaration,
	}
	binding.runtime = proxyhttp.NewBinding(
		manager.context,
		manager.httpConfiguration,
		clientID,
		bindingID,
		declaration.Domain,
		manager.linkBroker,
		manager.httpConnectionLimiter,
		binding.resolveTarget,
	)
	return binding, nil
}

func (binding *httpProxyBinding) resolveTarget() (link.Target, error) {
	binding.manager.mutex.Lock()
	defer binding.manager.mutex.Unlock()
	state := binding.manager.clients[binding.clientID]
	if state == nil || !state.active || state.sessionID != binding.sessionID ||
		state.httpProxies[binding.declaration.Name] != binding ||
		state.writer == nil {
		return link.Target{}, errors.New("HTTP proxy binding is inactive")
	}
	return link.Target{
		ClientID: binding.clientID, SessionID: binding.sessionID,
		BindingName: binding.declaration.Name, TrafficType: link.TrafficTypeHTTP,
		BindingID: binding.bindingID, Writer: state.writer,
		Authentication: state.authentication,
		MaxActiveLinks: state.maxActiveLinks,
	}, nil
}

func (binding *httpProxyBinding) close() {
	binding.runtime.Close()
}

func closeHTTPBindings(
	bindings map[string]*httpProxyBinding,
	exclusions map[string]*httpProxyBinding,
) {
	for name, binding := range bindings {
		if exclusions[name] != binding {
			binding.close()
		}
	}
}

// ServeHTTP routes one public HTTP request to its registered binding.
func (manager *Registry) ServeHTTP(writer http.ResponseWriter, request *http.Request) {
	startedAt := time.Now()
	if request.Method == http.MethodConnect {
		manager.logHTTPRequest(request, "rejected", "method_not_allowed", "")
		proxyhttp.WriteError(writer, request, http.StatusMethodNotAllowed)
		return
	}
	domain, err := proxyhttp.NormalizeRequestHost(request.Host)
	if err != nil {
		manager.logHTTPRequest(request, "rejected", "invalid_host", "")
		proxyhttp.WriteError(writer, request, http.StatusBadRequest)
		return
	}
	if request.TLS != nil {
		serverName, serverNameError := proxyhttp.NormalizeServerName(request.TLS.ServerName)
		if serverNameError != nil || serverName != domain {
			manager.logHTTPRequest(request, "rejected", "sni_host_mismatch", domain)
			proxyhttp.WriteError(writer, request, http.StatusMisdirectedRequest)
			return
		}
	}
	upgrade := proxyhttp.IsUpgradeRequest(request)
	if upgrade && proxyhttp.HeaderContainsToken(request.Header.Values("Upgrade"), "h2c") {
		manager.logHTTPRequest(request, "rejected", "unsupported_upgrade", domain)
		proxyhttp.WriteError(writer, request, http.StatusBadRequest)
		return
	}
	http2 := request.ProtoMajor == 2

	manager.mutex.Lock()
	binding := manager.httpDomains[domain]
	if binding == nil {
		manager.mutex.Unlock()
		manager.logHTTPRequest(request, "rejected", "domain_not_registered", domain)
		proxyhttp.WriteError(writer, request, http.StatusMisdirectedRequest)
		return
	}
	publicScheme := protocol.HTTPPublicScheme(requestScheme(request))
	if !binding.declaration.AllowsPublicScheme(publicScheme) {
		manager.mutex.Unlock()
		manager.logHTTPRequest(request, "rejected", "public_scheme_not_registered", domain)
		proxyhttp.WriteError(writer, request, http.StatusMisdirectedRequest)
		return
	}
	state := manager.clients[binding.clientID]
	if state == nil || !state.active || state.sessionID != binding.sessionID ||
		state.httpProxies[binding.declaration.Name] != binding {
		manager.mutex.Unlock()
		manager.logHTTPRequest(request, "rejected", "proxy_inactive", domain)
		proxyhttp.WriteError(writer, request, http.StatusServiceUnavailable)
		return
	}
	var requests context.Context
	allowed := manager.httpActiveRequests < manager.httpConfiguration.Limits.MaxConcurrentRequests &&
		state.httpActiveRequests < manager.httpConfiguration.Limits.MaxConcurrentRequestsPerClient &&
		(!upgrade || (manager.httpActiveUpgrades < manager.httpConfiguration.Limits.MaxUpgradeConnections &&
			state.httpActiveUpgrades < manager.httpConfiguration.Limits.MaxUpgradeConnectionsPerClient))
	if allowed {
		requests, allowed = binding.runtime.Acquire(upgrade, http2, manager.httpConfiguration)
	}
	if !allowed {
		manager.mutex.Unlock()
		manager.logHTTPRequest(request, "rejected", "capacity_exceeded", domain)
		proxyhttp.WriteError(writer, request, http.StatusServiceUnavailable)
		return
	}
	manager.httpActiveRequests++
	state.httpActiveRequests++
	if upgrade {
		manager.httpActiveUpgrades++
		state.httpActiveUpgrades++
	}
	manager.mutex.Unlock()
	manager.logHTTPRequest(request, "accepted", "", domain)

	defer func() {
		binding.runtime.Release(upgrade, http2)
		manager.mutex.Lock()
		manager.httpActiveRequests--
		state.httpActiveRequests--
		if upgrade {
			manager.httpActiveUpgrades--
			state.httpActiveUpgrades--
		}
		manager.mutex.Unlock()
	}()
	requestResult := binding.runtime.ServeHTTPResult(requests, writer, request)
	if requestResult.ErrorCode != "" {
		if count, emit := manager.httpFailureLogs.Record(time.Now()); emit {
			manager.logger.WithComponent("proxy_http").WarnWithFields(
				"HTTP proxy request failed; additional failures are rate limited",
				nil,
				map[string]any{
					"event":         "http_request_failure_summary",
					"failure_count": count,
					"scope":         "http_proxy",
				},
			)
		}
	}
	if !manager.logger.DebugEnabled() {
		return
	}
	result := "completed"
	if requestResult.ErrorCode != "" {
		result = "failed"
	}
	fields := map[string]any{
		"event":          "http_request_completed",
		"client_id":      binding.clientID,
		"session_id":     binding.sessionID,
		"proxy_name":     binding.declaration.Name,
		"proxy_type":     protocol.ProxyTypeHTTP,
		"scheme":         requestScheme(request),
		"method":         request.Method,
		"host":           domain,
		"protocol":       request.Proto,
		"remote_address": request.RemoteAddr,
		"result":         result,
		"status_code":    requestResult.StatusCode,
		"duration_ms":    time.Since(startedAt).Milliseconds(),
	}
	if requestResult.ErrorCode != "" {
		fields["reason"] = requestResult.ErrorCode
		fields["error_code"] = requestResult.ErrorCode
	}
	if requestResult.Err != nil {
		// HTTP parser errors can include fragments of untrusted headers.
		fields["error_type"] = fmt.Sprintf("%T", requestResult.Err)
	}

	manager.logger.WithComponent("proxy_http").DebugWithFields(
		"HTTP request completed",
		fields,
	)
}

func (manager *Registry) logHTTPRequest(
	request *http.Request,
	result string,
	reason string,
	domain string,
) {
	if result == "accepted" {
		if !manager.logger.TraceEnabled() {
			return
		}
	} else if !manager.logger.DebugEnabled() {
		return
	}
	fields := map[string]any{
		"event":          "http_request_routed",
		"scheme":         requestScheme(request),
		"method":         request.Method,
		"host":           domain,
		"protocol":       request.Proto,
		"remote_address": request.RemoteAddr,
		"result":         result,
	}
	if reason != "" {
		fields["reason"] = reason
	}
	logger := manager.logger.WithComponent("proxy_http")
	if result == "accepted" {
		logger.TraceWithFields("HTTP request routed", fields)
		return
	}
	logger.DebugWithFields(
		"HTTP request routed",
		fields,
	)
}

func requestScheme(request *http.Request) string {
	if request.TLS != nil {
		return "https"
	}
	return "http"
}
