package server

import (
	"fmt"
	"reflect"

	"github.com/acexy/portway/internal/config"
)

// preparedConfiguration owns candidate values only; publication and resource
// retirement remain in applyConfigurationCandidate.
type preparedConfiguration struct {
	configuration     config.ServerConfig
	changes           configurationChanges
	httpsCertificates *httpsCertificateSnapshot
	httpsDigest       string
}

type configurationChanges struct {
	authentication    bool
	governedClients   bool
	managedClients    bool
	forwards          bool
	virtualNetwork    bool
	mirror            bool
	httpsCertificates bool
	logLevel          bool
}

func (changes configurationChanges) authenticationChanged() bool {
	return changes.authentication || changes.governedClients || changes.managedClients
}

func (changes configurationChanges) forwardPolicyChanged() bool {
	return changes.forwards || changes.governedClients || changes.managedClients
}

func (changes configurationChanges) any() bool {
	return changes.authenticationChanged() || changes.forwards || changes.virtualNetwork ||
		changes.mirror || changes.httpsCertificates || changes.logLevel
}

// Prepare immutable data before entering the registration barrier.
// Preserve validation order so rejected candidates report the same first error.
func (s *Service) prepareConfigurationCandidate(
	current config.ServerConfig,
	candidate config.ServerConfig,
) (*preparedConfiguration, error) {
	prepared := &preparedConfiguration{}
	if err := config.ValidateForwardConfiguration(candidate); err != nil {
		return nil, err
	}
	if err := config.ValidateProxyMirrorConfiguration(candidate); err != nil {
		return nil, err
	}
	if err := validateVNetConfigurationTransition(current.VirtualNetwork, candidate.VirtualNetwork); err != nil {
		return nil, err
	}

	if candidate.Authentication.NeedsGeneratedSharedToken() {
		// Only startup may issue a credential and show it to the operator.
		if !current.SharedTokenGenerated || current.Authentication.Shared.Token == "" {
			return nil, restartRequiredError{field: "authentication.shared.token"}
		}
		candidate.Authentication.Shared.Token = current.Authentication.Shared.Token
		candidate.SharedTokenGenerated = true
	}
	if candidate.Transport != current.Transport {
		return nil, restartRequiredError{
			field: changedYAMLField("transport", current.Transport, candidate.Transport),
		}
	}
	if candidate.Proxies.BindIP != current.Proxies.BindIP {
		return nil, restartRequiredError{
			field: "proxies.bind_ip",
		}
	}
	if candidate.Proxies.HTTP.Listeners.HTTP.ListenAddress != current.Proxies.HTTP.Listeners.HTTP.ListenAddress {
		return nil, restartRequiredError{field: "proxies.http.listeners.http.listen_address"}
	}
	if candidate.Proxies.HTTP.Listeners.HTTPS.ListenAddress != current.Proxies.HTTP.Listeners.HTTPS.ListenAddress {
		return nil, restartRequiredError{field: "proxies.http.listeners.https.listen_address"}
	}
	if candidate.Proxies.HTTP.HTTPConfig != current.Proxies.HTTP.HTTPConfig {
		return nil, restartRequiredError{
			field: changedYAMLField(
				"proxies.http",
				current.Proxies.HTTP.HTTPConfig,
				candidate.Proxies.HTTP.HTTPConfig,
			),
		}
	}
	prepared.changes.httpsCertificates = !reflect.DeepEqual(
		candidate.Proxies.HTTP.Listeners.HTTPS.Certificates,
		current.Proxies.HTTP.Listeners.HTTPS.Certificates,
	)
	if prepared.changes.httpsCertificates {
		if s.httpsCertificates == nil {
			return nil, restartRequiredError{
				field: "proxies.http.listeners.https.certificates",
			}
		}
		var err error
		prepared.httpsCertificates, prepared.httpsDigest, err = loadHTTPSCertificates(candidate.Proxies.HTTP.Listeners.HTTPS)
		if err != nil {
			return nil, fmt.Errorf("reload HTTPS certificate: %w", err)
		}
	}
	if candidate.Proxies.UDP != current.Proxies.UDP {
		return nil, restartRequiredError{
			field: changedYAMLField("proxies.udp", current.Proxies.UDP.ProxySettings(), candidate.Proxies.UDP.ProxySettings()),
		}
	}
	if candidate.Security != current.Security {
		return nil, restartRequiredError{
			field: changedYAMLField("security", current.Security, candidate.Security),
		}
	}
	if candidate.Operations != current.Operations {
		return nil, restartRequiredError{
			field: changedYAMLField("operations", current.Operations, candidate.Operations),
		}
	}
	if err := validateManagedRevisionTransitions(current, candidate); err != nil {
		return nil, err
	}
	prepared.configuration = candidate
	prepared.changes.authentication = candidate.SharedTokenGenerated != current.SharedTokenGenerated ||
		candidate.Authentication != current.Authentication
	prepared.changes.governedClients = !reflect.DeepEqual(candidate.GovernedClients, current.GovernedClients)
	prepared.changes.managedClients = !reflect.DeepEqual(candidate.ManagedClients, current.ManagedClients)
	prepared.changes.forwards = !reflect.DeepEqual(candidate.Forwards, current.Forwards)
	prepared.changes.virtualNetwork = !reflect.DeepEqual(candidate.VirtualNetwork, current.VirtualNetwork)
	prepared.changes.mirror = !reflect.DeepEqual(candidate.Proxies.Mirror, current.Proxies.Mirror)
	prepared.changes.logLevel = candidate.LogLevel != current.LogLevel
	return prepared, nil
}
