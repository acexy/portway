package client

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/acexy/golang-toolkit/util/json"
	"github.com/acexy/portway/internal/config"
	"github.com/acexy/portway/internal/logging"
	"github.com/acexy/portway/internal/protocol"
	"github.com/acexy/portway/internal/transport"
)

func TestReconnectDelayWithJitterStaysWithinConfiguredRange(t *testing.T) {
	t.Parallel()

	baseDelay := 20 * time.Second
	minimumDelay := baseDelay * (100 - reconnectJitterPercent) / 100
	maximumDelay := baseDelay * (100 + reconnectJitterPercent) / 100

	for range 100 {
		delay := reconnectDelayWithJitter(baseDelay)
		if delay < minimumDelay || delay > maximumDelay {
			t.Fatalf(
				"jittered delay %s is outside range %s to %s",
				delay,
				minimumDelay,
				maximumDelay,
			)
		}
	}
}

func TestReconnectPoliciesSeparateRecoveryFromRegistration(t *testing.T) {
	testCases := []struct {
		name     string
		phase    reconnectPhase
		initial  time.Duration
		expected []time.Duration
	}{
		{
			name:     "session recovery",
			phase:    reconnectPhaseRecovery,
			initial:  initialRecoveryReconnectDelay,
			expected: []time.Duration{time.Second, 2 * time.Second, 3 * time.Second, 3 * time.Second},
		},
		{
			name:     "registration",
			phase:    reconnectPhaseRegistration,
			initial:  initialRegistrationReconnectDelay,
			expected: []time.Duration{2 * time.Second, 4 * time.Second, 8 * time.Second, 15 * time.Second, 30 * time.Second},
		},
	}
	for _, testCase := range testCases {
		t.Run(testCase.name, func(t *testing.T) {
			delay := testCase.initial
			for index, expected := range testCase.expected {
				delay = nextReconnectDelay(delay, testCase.phase)
				if delay != expected {
					t.Fatalf("delay %d = %s, want %s", index+1, delay, expected)
				}
			}
		})
	}
	if reconnectPhaseForSession("session-one") != reconnectPhaseRecovery {
		t.Fatal("session ID did not select recovery retry policy")
	}
	if reconnectPhaseForSession("") != reconnectPhaseRegistration {
		t.Fatal("empty session ID did not select registration retry policy")
	}
}

func TestClassifyControlProtocolError(t *testing.T) {
	t.Parallel()

	invalidMessage := fmt.Errorf(
		"%w: unsupported control version",
		protocol.ErrInvalidControlMessage,
	)
	classified := classifyControlProtocolError(invalidMessage)
	if !errors.Is(classified, transport.ErrProtocol) {
		t.Fatalf("classified error = %v, want transport.ErrProtocol", classified)
	}

	networkError := errors.New("network unavailable")
	if classified := classifyControlProtocolError(networkError); classified != networkError {
		t.Fatalf("network error changed to %v", classified)
	}
}

func TestControlFailureDetails(t *testing.T) {
	if stage := controlFailureStage(false); stage != "session_setup" {
		t.Fatalf("setup stage = %q", stage)
	}
	if stage := controlFailureStage(true); stage != "control_loop" {
		t.Fatalf("established stage = %q", stage)
	}
	err := &remoteSessionError{code: protocol.SessionErrorSessionExpired, retryable: true}
	if code := controlFailureCode(err); code != string(protocol.SessionErrorSessionExpired) {
		t.Fatalf("failure code = %q", code)
	}
}

func TestLocalDeclarationsFollowManagementMode(t *testing.T) {
	testCases := []struct {
		name         string
		mode         protocol.ManagementMode
		proxyCount   int
		forwardCount int
		wantError    error
	}{
		{name: "missing mode", proxyCount: 1, wantError: transport.ErrProtocol},
		{name: "unknown mode", mode: "unknown", proxyCount: 1, wantError: transport.ErrProtocol},
		{name: "shared empty", mode: "shared_token", wantError: errLocalDeclarationsRequired},
		{name: "governed empty", mode: "governed", wantError: errLocalDeclarationsRequired},
		{name: "shared configured", mode: "shared_token", proxyCount: 1},
		{name: "governed configured", mode: "governed", proxyCount: 1},
		{name: "managed empty", mode: "managed"},
		{name: "managed configured", mode: "managed", proxyCount: 1, wantError: errManagedLocalDeclarations},
		{name: "shared forward only", mode: "shared_token", forwardCount: 1},
		{name: "governed forward only", mode: "governed", forwardCount: 1},
		{name: "managed forward configured", mode: "managed", forwardCount: 1, wantError: errManagedLocalDeclarations},
	}
	for _, testCase := range testCases {
		t.Run(testCase.name, func(t *testing.T) {
			err := validateLocalDeclarations(testCase.mode, testCase.proxyCount, testCase.forwardCount)
			if testCase.wantError == nil {
				if err != nil {
					t.Fatalf("valid mode configuration was rejected: %v", err)
				}
				return
			}
			if !errors.Is(err, testCase.wantError) || !transport.IsPermanent(err) {
				t.Fatalf("error = %v, want permanent %v", err, testCase.wantError)
			}
		})
	}
}

func TestDecodeAuthenticationFailureHidesSessionDetails(t *testing.T) {
	payload, err := json.ToBytesError(protocol.SessionError{
		Code:      protocol.SessionErrorAuthenticationFailed,
		Message:   "credential or client identity mismatch",
		Retryable: false,
	})
	if err != nil {
		t.Fatal(err)
	}
	err = decodeRemoteSessionError(protocol.Envelope{
		Type:    protocol.MessageSessionError,
		Payload: payload,
	}, false)
	if !errors.Is(err, transport.ErrAuthentication) ||
		err.Error() != "authentication failed" {
		t.Fatalf("authentication details were exposed: %v", err)
	}
}

func TestSessionExpiryOnlyAppliesToRecovery(t *testing.T) {
	expired := protocol.Envelope{Type: protocol.MessageSessionError, Payload: []byte(`{"code":"session_expired","retryable":true}`)}
	if err := decodeRemoteSessionError(expired, false); !errors.Is(err, transport.ErrProtocol) {
		t.Fatalf("fresh registration could retry immediately: %v", err)
	}
	var rejection *remoteSessionError
	if err := decodeRemoteSessionError(expired, true); !errors.As(err, &rejection) || rejection.code != protocol.SessionErrorSessionExpired {
		t.Fatalf("valid recovery rejection lost: %v", err)
	}
}

func TestSessionErrorRejectsUntrustedDiagnostics(t *testing.T) {
	for _, payload := range []string{
		`{"code":"unknown","message":"first\nsecond"}`,
		`{"code":"unknown","message":"` + strings.Repeat("a", 513) + `"}`,
	} {
		if err := decodeRemoteSessionError(protocol.Envelope{Payload: []byte(payload)}, false); !errors.Is(err, transport.ErrProtocol) {
			t.Fatalf("invalid diagnostic accepted: %v", err)
		}
	}
}

func TestKnownSessionErrorRetryPolicy(t *testing.T) {
	testCases := []protocol.SessionError{
		{Code: protocol.SessionErrorAuthenticationFailed, Retryable: false},
		{Code: protocol.SessionErrorInvalidClientID, Retryable: false},
		{Code: protocol.SessionErrorClientIDAlreadyOnline, Retryable: false},
		{Code: protocol.SessionErrorResumeSessionMismatch, Retryable: false},
		{Code: protocol.SessionErrorClientIDRecoveryPending, Retryable: true},
		{Code: protocol.SessionErrorSessionExpired, Retryable: true},
		{Code: protocol.SessionErrorServerCapacityReached, Retryable: true},
	}
	for _, testCase := range testCases {
		if err := validateSessionErrorRetryable(testCase); err != nil {
			t.Fatalf("valid %q response was rejected: %v", testCase.Code, err)
		}
		testCase.Retryable = !testCase.Retryable
		if err := validateSessionErrorRetryable(testCase); !errors.Is(err, transport.ErrProtocol) {
			t.Fatalf("error %q contradiction was accepted: %v", testCase.Code, err)
		}
	}
}

func TestValidateManagedPreparationVerifiesDigest(t *testing.T) {
	proxies := []protocol.ManagedProxy{}
	digest := sha256.Sum256([]byte(`{"proxies":[],"forwards":[]}`))
	preparation := protocol.ManagedConfigPrepare{
		Revision: 1,
		Digest:   hex.EncodeToString(digest[:]),
		Proxies:  proxies, Forwards: []protocol.ManagedForward{},
	}
	if _, _, err := validateManagedPreparation(preparation); err != nil {
		t.Fatalf("valid managed preparation was rejected: %v", err)
	}
	for _, incomplete := range []protocol.ManagedConfigPrepare{
		{Revision: 1, Proxies: proxies, Digest: preparation.Digest},
		{Revision: 1, Forwards: []protocol.ManagedForward{}, Digest: preparation.Digest},
	} {
		if _, _, err := validateManagedPreparation(incomplete); !errors.Is(err, transport.ErrProtocol) {
			t.Fatalf("incomplete managed payload: %v", err)
		}
	}
	digest[0] ^= 1
	preparation.Digest = hex.EncodeToString(digest[:])
	if _, _, err := validateManagedPreparation(preparation); err == nil {
		t.Fatal("managed preparation with invalid digest was accepted")
	}
}

func TestValidateManagedPreparationRejectsInvalidProxyPermanently(t *testing.T) {
	proxies := []protocol.ManagedProxy{{
		Name:      "invalid",
		Type:      protocol.ProxyTypeTCP,
		LocalIP:   "127.0.0.1",
		LocalPort: 0,
	}}
	digest, err := protocol.ManagedConfigurationDigest(proxies, []protocol.ManagedForward{})
	if err != nil {
		t.Fatal(err)
	}
	_, _, err = validateManagedPreparation(protocol.ManagedConfigPrepare{
		Revision: 1,
		Digest:   digest,
		Proxies:  proxies, Forwards: []protocol.ManagedForward{},
	})
	if !errors.Is(err, transport.ErrProtocol) {
		t.Fatalf("invalid managed configuration was not permanent: %v", err)
	}
}

func TestRuntimeIdentityAndProxiesDoNotMutateStartupConfiguration(t *testing.T) {
	configuration := config.DefaultClient()
	configuration.Authentication.ClientID = "startup-client"
	configuration.Proxies = []config.ProxyConfig{{
		Name:  "startup",
		Type:  "tcp",
		Local: config.EndpointConfig{IP: "127.0.0.1", Port: 1},
	}}
	service := NewService(logging.New("test"), configuration)
	session := &controlSession{proxies: service.configuration.Proxies}
	session.publishManagedProxies([]config.ProxyConfig{{
		Name:  "managed",
		Type:  "tcp",
		Local: config.EndpointConfig{IP: "127.0.0.1", Port: 2},
	}}, protocol.ManagedConfigStatus{Revision: 1})

	if service.configuration.Authentication.ClientID != "startup-client" ||
		len(service.configuration.Proxies) != 1 ||
		service.configuration.Proxies[0].Name != "startup" {
		t.Fatalf("runtime state mutated startup configuration: %+v", service.configuration)
	}
	if session.managedStatus.Revision != 1 ||
		session.proxies[0].Name != "managed" {
		t.Fatal("runtime revision or proxy snapshot was not updated")
	}
}

func TestClassifyLinkDialFailure(t *testing.T) {
	t.Parallel()

	cancelledContext, cancel := context.WithCancel(context.Background())
	cancel()

	tests := []struct {
		name           string
		ctx            context.Context
		transportError error
		localError     error
		expected       protocol.LinkErrorCode
	}{
		{
			name:     "session cancelled",
			ctx:      cancelledContext,
			expected: protocol.LinkErrorCancelled,
		},
		{
			name:           "transport failed and local dial was cancelled",
			ctx:            context.Background(),
			transportError: errors.New("transport unavailable"),
			localError:     context.Canceled,
			expected:       protocol.LinkErrorTransportFailed,
		},
		{
			name:           "local failed and transport dial was cancelled",
			ctx:            context.Background(),
			transportError: context.Canceled,
			localError:     errors.New("connection refused"),
			expected:       protocol.LinkErrorLocalDialFailed,
		},
		{
			name:       "local dial timed out",
			ctx:        context.Background(),
			localError: context.DeadlineExceeded,
			expected:   protocol.LinkErrorLocalDialFailed,
		},
	}

	for _, test := range tests {
		test := test
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()
			actual := classifyLinkDialFailure(
				test.ctx,
				test.transportError,
				test.localError,
			)
			if actual != test.expected {
				t.Fatalf("expected %s, got %s", test.expected, actual)
			}
		})
	}
}
