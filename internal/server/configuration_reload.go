package server

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"reflect"
	"sort"
	"strings"
	"time"

	"github.com/acexy/golang-toolkit/util/coll"

	"github.com/acexy/portway/internal/authentication"
	"github.com/acexy/portway/internal/config"
	forwardregistry "github.com/acexy/portway/internal/forward/registry"
	"github.com/acexy/portway/internal/logging"
	"github.com/acexy/portway/internal/protocol"
	proxyregistry "github.com/acexy/portway/internal/proxy/registry"
	"github.com/acexy/portway/internal/session"
)

func (s *Service) watchConfiguration(ctx context.Context) {
	defer s.rollouts.Wait()
	sourcePath := s.configuration.snapshot().SourcePath
	if sourcePath == "" {
		return
	}
	ticker := time.NewTicker(3 * time.Second)
	defer ticker.Stop()
	lastError := ""
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
		if lastError == "" {
			unchanged, checkError := config.ServerSourcesUnchanged(s.configuration.snapshot())
			if checkError == nil && unchanged {
				continue
			}
		}
		candidate, err := config.LoadServer(sourcePath)
		if err == nil {
			err = s.applyConfigurationCandidateContext(ctx, candidate)
		}
		if err != nil {
			if err.Error() != lastError {
				fields := map[string]any{
					"event":       "config_reload_failed",
					"error_code":  reloadErrorCode(err),
					"generation":  s.currentConfigurationGeneration(),
					"config_file": sourcePath,
				}
				var restartError restartRequiredError
				if errors.As(err, &restartError) {
					fields["field"] = restartError.field
				}
				s.logger.WithComponent("config_reload").WithFields(fields).Warn(
					"configuration reload failed; previous snapshot remains active",
					err,
				)
				lastError = err.Error()
			}
			continue
		}
		if lastError != "" {
			s.logger.WithComponent("config_reload").InfoWithFields(
				"configuration reload recovered",
				map[string]any{
					"event":       "config_reload_recovered",
					"config_file": sourcePath,
				},
			)
			lastError = ""
		}
	}
}

func (s *Service) watchHTTPSCertificate(ctx context.Context) {
	ticker := time.NewTicker(3 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			s.httpsCertificates.reloadCurrent()
		}
	}
}

func (s *Service) applyConfigurationCandidate(candidate config.ServerConfig) error {
	return s.applyConfigurationCandidateContext(context.Background(), candidate)
}

func (s *Service) applyConfigurationCandidateContext(
	ctx context.Context,
	candidate config.ServerConfig,
) error {
	// Only the configuration watcher publishes generations. Serialize direct
	// callers too, without blocking registration during validation and file I/O.
	s.reloadMutex.Lock()
	defer s.reloadMutex.Unlock()
	current := s.configuration.snapshot()
	prepared, err := s.prepareConfigurationCandidate(current, candidate)
	if err != nil {
		return err
	}
	candidate = prepared.configuration
	changes := prepared.changes
	if !changes.any() {
		s.configuration.updateSourceDigest(candidate.SourceDigest)
		return nil
	}
	var snapshot *authentication.Snapshot
	var revokedContexts []authentication.Context
	var tokensChanged, allCredentialsRevoked bool
	if changes.authenticationChanged() {
		snapshot, err = config.BuildAuthenticationSnapshot(candidate)
		if err != nil {
			return err
		}
		currentContexts := s.authenticationStore.Load().Contexts()
		revokedContexts = revokedAuthenticationContexts(currentContexts, snapshot, current, candidate)
		tokensChanged = authenticationTokensChanged(current, candidate)
		allCredentialsRevoked = len(revokedContexts) != 0 && len(revokedContexts) == len(currentContexts)
	}
	var governedAdded, governedChanged, governedRemoved int
	if changes.governedClients {
		governedAdded, governedChanged, governedRemoved = mapChangeCounts(current.GovernedClients, candidate.GovernedClients)
	}
	var managedChanges []string
	var managedAdded, managedChanged, managedRemoved int
	if changes.managedClients {
		managedAdded, managedChanged, managedRemoved = mapChangeCounts(current.ManagedClients, candidate.ManagedClients)
		managedChanges = changedManagedClients(current, candidate)
	}
	currentPolicy := s.configuration.forwardIndex()
	candidatePolicy := currentPolicy
	if changes.forwardPolicyChanged() {
		candidatePolicy = indexForwardPolicy(candidate)
	}
	s.authenticationBarrier.Lock()
	barrierHeld := true
	defer func() {
		if barrierHeld {
			s.authenticationBarrier.Unlock()
		}
	}()
	var reservationTransaction *proxyregistry.ManagedReservationTransaction
	if s.proxyRegistry != nil {
		reservationTransaction, err = s.proxyRegistry.BeginManagedReservationUpdate(
			candidate.ManagedClients,
			candidate.Proxies.Mirror,
		)
		if err != nil {
			return fmt.Errorf("validate managed reservations: %w", err)
		}
		defer reservationTransaction.Rollback()
	}
	if changes.mirror && reservationTransaction != nil {
		if err := reservationTransaction.ConfigureMirrorGroups(candidate.Proxies.Mirror); err != nil {
			return fmt.Errorf("prepare proxy mirror groups: %w", err)
		}
	}
	// Change only the level of the initialized logger after every fallible
	// candidate validation has succeeded. EnableConsole is startup-only and the
	// underlying logger deliberately panics when initialized more than once.
	if changes.logLevel {
		if err := logging.SetConsoleLevel(candidate.LogLevel); err != nil {
			return fmt.Errorf("apply log level: %w", err)
		}
	}
	// Publish the prepared generation before detaching revoked session resources.
	candidate.Generation = current.Generation + 1

	if changes.httpsCertificates {
		s.httpsCertificates.publish(
			candidate.Proxies.HTTPS,
			prepared.httpsCertificates,
			prepared.httpsDigest,
		)
	}
	s.configuration.publish(candidate, candidatePolicy)
	if snapshot != nil {
		s.authenticationStore.ReplaceRevoking(snapshot, revokedContexts)
	}
	if reservationTransaction != nil {
		reservationTransaction.Commit()
	}

	var revokedSessions []session.ExpiredClient
	cleanupCallbacks := make([]func(), 0)
	if snapshot != nil {
		revokedSessions = s.clientRegistry.RevokeStale(s.authenticationStore.Load())
		if s.proxyRegistry != nil {
			for _, revoked := range revokedSessions {
				cleanupCallbacks = append(
					cleanupCallbacks,
					s.proxyRegistry.Detach(revoked.ClientID, revoked.SessionID),
				)
			}
		}
	}
	var forwardNotifications *forwardregistry.PolicyNotifications
	var retireForward func()
	if s.forwardRegistry != nil && changes.forwardPolicyChanged() {
		forwardNotifications, retireForward = s.forwardRegistry.PublishPolicy(
			candidate.Generation,
			func(context authentication.Context, declaration protocol.ForwardDeclaration) bool {
				return forwardPolicyChanged(currentPolicy, candidatePolicy, context, declaration)
			},
		)
	}
	s.authenticationBarrier.Unlock()
	barrierHeld = false
	if retireForward != nil {
		retireForward()
	}

	// Retire resources and notify clients only after releasing the barrier.
	if s.transportServer != nil && len(revokedContexts) > 0 {
		s.transportServer.RevokeAuthentication(revokedContexts)
	}
	for _, cleanup := range cleanupCallbacks {
		cleanup()
	}
	for _, revoked := range revokedSessions {
		if s.forwardRegistry != nil {
			s.forwardRegistry.Remove(revoked.ClientID, revoked.SessionID)
		}
		if revoked.Connection != nil {
			_ = revoked.Connection.Close()
		}
	}
	if changes.virtualNetwork && s.vnetRuntime != nil {
		s.vnetRuntime.applyConfiguration(candidate.VirtualNetwork, candidate.Generation)
		for _, node := range candidate.VirtualNetwork.Nodes {
			current := s.managed.get(node.ClientID)
			if current != nil && s.needsVNetNegotiation(current.authentication, current.advertised, current.capabilities) {
				_ = current.connection.Close()
			}
		}
	}
	forwardNotifications.Deliver(ctx)
	rolloutCount := s.rolloutManagedConfigurations(ctx, managedChanges, candidate)
	s.logger.WithComponent("config_reload").InfoWithFields(
		"configuration reload applied",
		map[string]any{
			"event":                     "config_reload_applied",
			"config_file":               candidate.SourcePath,
			"governed_clients_path":     candidate.Authentication.GovernedClientsPath,
			"managed_clients_path":      candidate.Authentication.ManagedClientsPath,
			"old_generation":            current.Generation,
			"new_generation":            candidate.Generation,
			"log_level_changed":         changes.logLevel,
			"https_certificate_changed": changes.httpsCertificates,
			"shared_authentication_changed": !reflect.DeepEqual(
				candidate.Authentication.SharedToken,
				current.Authentication.SharedToken,
			),
			"governed_added":          governedAdded,
			"governed_changed":        governedChanged,
			"governed_removed":        governedRemoved,
			"managed_added":           managedAdded,
			"managed_changed":         managedChanged,
			"managed_removed":         managedRemoved,
			"managed_rollouts":        rolloutCount,
			"tokens_changed":          tokensChanged,
			"virtual_network_changed": changes.virtualNetwork,
			"all_credentials_revoked": allCredentialsRevoked,
			"revoked_authentications": len(revokedContexts),
			"revoked_sessions":        len(revokedSessions),
		},
	)
	return nil
}

func authenticationTokensChanged(
	current config.ServerConfig,
	candidate config.ServerConfig,
) bool {
	// Compare identities in place without building a second map of credentials.
	return !reflect.DeepEqual(current.Authentication.SharedToken, candidate.Authentication.SharedToken) ||
		!maps.EqualFunc(current.GovernedClients, candidate.GovernedClients, func(a, b config.GovernedClientConfig) bool {
			return a.Authentication == b.Authentication
		}) ||
		!maps.EqualFunc(current.ManagedClients, candidate.ManagedClients, func(a, b config.ManagedClientConfig) bool {
			return a.Authentication == b.Authentication
		})
}

func (s *Service) rolloutManagedConfigurations(
	ctx context.Context,
	clientIDs []string,
	candidate config.ServerConfig,
) int {
	count := 0
	for _, clientID := range clientIDs {
		managed := s.managed.get(clientID)
		if managed == nil {
			continue
		}
		desired := candidate.ManagedClients[clientID]
		if managed.effectiveRevision.Load() == desired.Configuration.Revision {
			continue
		}
		if !managed.rolling.CompareAndSwap(false, true) {
			// A newer desired generation supersedes an incomplete exchange.
			s.unregisterManagedSession(clientID, managed.sessionID)
			_ = managed.connection.Close()
			continue
		}
		count++
		generation := candidate.Generation
		s.rollouts.Go(func() {
			defer managed.rolling.Store(false)
			if err := s.rolloutManagedConfiguration(
				ctx,
				clientID,
				managed,
				desired,
			); err != nil {
				_ = managed.connection.Close()
				s.logger.WithComponent("config_reload").WithFields(map[string]any{
					"event":              "managed_config_rollout_failed",
					"client_id":          clientID,
					"generation":         generation,
					"error_code":         "managed_config_rollout_failed",
					"desired_revision":   desired.Configuration.Revision,
					"effective_revision": managed.effectiveRevision.Load(),
				}).Error("managed configuration rollout failed", err)
			}
		})
	}
	return count
}

func validateManagedRevisionTransitions(
	current config.ServerConfig,
	candidate config.ServerConfig,
) error {
	for clientID, next := range candidate.ManagedClients {
		previous, exists := current.ManagedClients[clientID]
		if !exists || previous.Authentication.Token != next.Authentication.Token ||
			reflect.DeepEqual(previous.Configuration, next.Configuration) {
			continue
		}
		if next.Configuration.Revision <= previous.Configuration.Revision {
			return fmt.Errorf(
				"managed client %q configuration.revision must increase from %d",
				clientID,
				previous.Configuration.Revision,
			)
		}
	}
	return nil
}

func (s *Service) currentConfigurationGeneration() uint64 {
	return s.configuration.snapshot().Generation
}

func reloadErrorCode(err error) string {
	var restartError restartRequiredError
	if errors.As(err, &restartError) {
		return "restart_required"
	}
	message := err.Error()
	switch {
	case strings.Contains(message, "changed while loading"):
		return "configuration_generation_changed"
	case strings.Contains(message, "globally unique"):
		return "duplicate_authentication_token"
	case strings.Contains(message, "decode configuration"):
		return "invalid_yaml"
	case strings.Contains(message, "exceeds"):
		return "configuration_limit_exceeded"
	case strings.Contains(message, "authentication directory"):
		return "authentication_directory_invalid"
	case strings.Contains(message, "HTTPS certificate") ||
		strings.Contains(message, "HTTPS private key"):
		return "https_certificate_invalid"
	default:
		return "invalid_configuration"
	}
}

func changedYAMLField(prefix string, current any, candidate any) string {
	return changedYAMLValue(prefix, reflect.ValueOf(current), reflect.ValueOf(candidate))
}

func changedYAMLValue(prefix string, current reflect.Value, candidate reflect.Value) string {
	if reflect.DeepEqual(current.Interface(), candidate.Interface()) {
		return ""
	}
	if current.Kind() != reflect.Struct {
		return prefix
	}
	valueType := current.Type()
	for index := range current.NumField() {
		if reflect.DeepEqual(current.Field(index).Interface(), candidate.Field(index).Interface()) {
			continue
		}
		name := strings.Split(valueType.Field(index).Tag.Get("yaml"), ",")[0]
		if name == "" || name == "-" {
			name = valueType.Field(index).Name
		}
		field := name
		if prefix != "" {
			field = prefix + "." + name
		}
		return changedYAMLValue(field, current.Field(index), candidate.Field(index))
	}
	return prefix
}

func revokedAuthenticationContexts(
	contexts []authentication.Context,
	candidateSnapshot *authentication.Snapshot,
	current config.ServerConfig,
	candidate config.ServerConfig,
) []authentication.Context {
	return coll.SliceFilter(contexts, func(context authentication.Context) bool {
		if !candidateSnapshot.ContainsRecord(context) {
			return true
		}
		// Managed configuration changes use the online rollout state machine.
		return context.Mode == authentication.ModeGoverned && !reflect.DeepEqual(
			current.GovernedClients[context.ClientID],
			candidate.GovernedClients[context.ClientID],
		)
	})
}

func changedManagedClients(
	current config.ServerConfig,
	candidate config.ServerConfig,
) []string {
	changed := coll.MapFilterToSlice(candidate.ManagedClients, func(clientID string, next config.ManagedClientConfig) (string, bool) {
		previous, exists := current.ManagedClients[clientID]
		if !exists || previous.Authentication.Token != next.Authentication.Token {
			return "", false
		}
		return clientID, !reflect.DeepEqual(previous.Configuration, next.Configuration)
	})
	if changed == nil {
		return []string{}
	}
	sort.Strings(changed)
	return changed
}

func mapChangeCounts[T any](current map[string]T, candidate map[string]T) (
	added int,
	changed int,
	removed int,
) {
	for key, next := range candidate {
		previous, exists := current[key]
		if !exists {
			added++
			continue
		}
		if !reflect.DeepEqual(previous, next) {
			changed++
		}
	}
	for key := range current {
		if _, exists := candidate[key]; !exists {
			removed++
		}
	}
	return added, changed, removed
}
