package protocol

import (
	"bytes"
	"encoding/binary"
	stdjson "encoding/json"
	jsonv2 "encoding/json/v2"
	"errors"
	"fmt"
	"io"

	"github.com/acexy/golang-toolkit/util/json"
)

const (
	controlHeaderSize      = 12
	controlEncodingJSON    = 1
	maxControlPayloadBytes = 1024 * 1024
	maxControlIDBytes      = 128
	maxControlNameBytes    = 64
	maxCapabilities        = 32
	maxCapabilityBytes     = 64
)

// ErrInvalidControlMessage indicates malformed framing or message content from
// a peer. I/O failures are not wrapped with this error.
var ErrInvalidControlMessage = errors.New("invalid control message")

// MessageType identifies a control protocol message.
type MessageType string

// Unknown message types and error codes can appear in diagnostics before dispatch.
func validControlName(name string) bool {
	if len(name) == 0 || len(name) > maxControlNameBytes {
		return false
	}
	for _, character := range name {
		if (character < 'a' || character > 'z') && (character < '0' || character > '9') && character != '_' {
			return false
		}
	}
	return true
}

// ValidErrorDetail bounds remote diagnostics before they reach logs or callers.
func ValidErrorDetail(code, message string) bool {
	return validControlName(code) && (message == "" || validateControlText("error message", message, 512) == nil)
}

// Capability identifies one negotiated control or proxy capability.
type Capability string

const (
	CapabilityTCP          Capability = "tcp"
	CapabilityUDP          Capability = "udp"
	CapabilityHTTP         Capability = "http"
	CapabilityJSONControl  Capability = "json-control"
	CapabilityTCPForward   Capability = "tcp_forward"
	CapabilityUDPForward   Capability = "udp_forward"
	CapabilityVNetIPv4     Capability = "vnet_ipv4"
	CapabilityVNetLoopback Capability = "vnet_loopback"
	CapabilityVNetP2PQUIC  Capability = "vnet_p2p_quic"
)

// ValidateCapabilities bounds the set retained for the lifetime of a Session.
// Unknown optional advertisements are filtered during negotiation.
func ValidateCapabilities(capabilities []Capability) error {
	if len(capabilities) > maxCapabilities {
		return errors.New("too many capabilities")
	}
	seen := make(map[Capability]bool, len(capabilities))
	for _, capability := range capabilities {
		if len(capability) == 0 || len(capability) > maxCapabilityBytes || seen[capability] {
			return errors.New("invalid or duplicate capability")
		}
		seen[capability] = true
	}
	if !seen[CapabilityJSONControl] {
		return errors.New("missing json-control capability")
	}
	if !seen[CapabilityVNetIPv4] && (seen[CapabilityVNetLoopback] || seen[CapabilityVNetP2PQUIC]) {
		return errors.New("missing VNet IPv4 capability")
	}
	return nil
}

// ManagementMode identifies who owns a client's proxy configuration.
type ManagementMode string

const (
	ManagementModeShared   ManagementMode = "shared_token"
	ManagementModeGoverned ManagementMode = "governed"
	ManagementModeManaged  ManagementMode = "managed"
)

const (
	// MessageClientHello starts control protocol negotiation.
	MessageClientHello MessageType = "client_hello"
	// MessageServerHello confirms control protocol negotiation.
	MessageServerHello MessageType = "server_hello"
	// MessageServerIdentification declares the server product and version.
	MessageServerIdentification MessageType = "server_identification"
	// MessageClientIdentification declares the client product and runtime environment.
	MessageClientIdentification MessageType = "client_identification"
	// MessagePing checks that a control session remains responsive.
	MessagePing MessageType = "ping"
	// MessagePong acknowledges a ping.
	MessagePong MessageType = "pong"
	// MessageSessionError reports a session registration or recovery rejection.
	MessageSessionError MessageType = "session_error"
	// MessageCloseSession requests immediate removal of an established client session.
	MessageCloseSession MessageType = "close_session"
	// MessageCloseAck confirms that a client session was removed.
	MessageCloseAck MessageType = "close_ack"
	// MessageOpenLink asks a client to establish one proxy data link.
	MessageOpenLink MessageType = "open_link"
	// MessageCancelLink cancels a pending data link.
	MessageCancelLink MessageType = "cancel_link"
	// MessageLinkFailed reports a client-side link setup failure.
	MessageLinkFailed MessageType = "link_failed"
	// MessageBindLink binds a RoleData connection to one pending link.
	MessageBindLink MessageType = "bind_link"
	// MessageBindResult reports a RoleData binding result.
	MessageBindResult MessageType = "bind_result"
	// MessageManagedConfigPrepare stages one complete server-owned configuration.
	MessageManagedConfigPrepare MessageType = "managed_config_prepare"
	// MessageManagedConfigPrepared confirms that a managed configuration is valid.
	MessageManagedConfigPrepared MessageType = "managed_config_prepared"
	// MessageManagedConfigActivate activates one prepared managed configuration.
	MessageManagedConfigActivate MessageType = "managed_config_activate"
	// MessageManagedConfigApplied confirms activation of a managed configuration.
	MessageManagedConfigApplied MessageType = "managed_config_applied"
	// MessageManagedConfigCommitted permits Forward traffic after registry publication.
	MessageManagedConfigCommitted MessageType = "managed_config_committed"
	// MessageSyncConfiguration atomically declares complete Proxy and Forward sets.
	MessageSyncConfiguration MessageType = "sync_configuration"
	// MessageSyncConfigurationResult reports a complete configuration result.
	MessageSyncConfigurationResult MessageType = "sync_configuration_result"
	// MessageRequestForwardLink asks the server to prepare one Forward Link.
	MessageRequestForwardLink MessageType = "request_forward_link"
	// MessageForwardLinkOffer returns an authorized one-time Forward Ticket.
	MessageForwardLinkOffer MessageType = "forward_link_offer"
	// MessageCancelForwardLink cancels a pending Forward Link.
	MessageCancelForwardLink MessageType = "cancel_forward_link"
	// MessageForwardLinkFailed reports Forward Link setup failure.
	MessageForwardLinkFailed MessageType = "forward_link_failed"
	// MessageForwardBindingRevoked deactivates one Forward Binding after reload.
	MessageForwardBindingRevoked MessageType = "forward_binding_revoked"
	// MessageForwardBindingActivated restores one dormant Forward Binding after reload.
	MessageForwardBindingActivated MessageType = "forward_binding_activated"
	// MessageVNetAssignment publishes the managed client's VNet configuration.
	MessageVNetAssignment MessageType = "vnet_assignment"
	// MessageVNetActivate permits the client to bind one complete VNet channel pool.
	MessageVNetActivate MessageType = "vnet_activate"
	// MessageVNetDeactivate stops VNet traffic without closing the control session.
	MessageVNetDeactivate MessageType = "vnet_deactivate"
	// MessageOpenVNetChannel grants one channel-index-specific binding ticket.
	MessageOpenVNetChannel MessageType = "open_vnet_channel"
	// MessageBindVNetChannel binds one RoleData stream to a VNet channel pool.
	MessageBindVNetChannel MessageType = "bind_vnet_channel"
	// MessageVNetBindResult confirms one VNet channel binding.
	MessageVNetBindResult MessageType = "vnet_bind_result"
	// MessageVNetStatus reports the client's current VNet readiness.
	MessageVNetStatus MessageType = "vnet_status"
	// MessageVNetPeerOffer coordinates one client-to-client QUIC path.
	MessageVNetPeerOffer MessageType = "vnet_peer_offer"
	// MessageVNetPeerActivate atomically publishes one ready peer path.
	MessageVNetPeerActivate MessageType = "vnet_peer_activate"
	// MessageVNetPeerStatus reports peer path readiness or failure.
	MessageVNetPeerStatus MessageType = "vnet_peer_status"
	// MessageVNetPeerRevoke closes one peer path generation.
	MessageVNetPeerRevoke MessageType = "vnet_peer_revoke"
	// MessageVNetPeerFlowOpen registers one authorized direct flow for relay fallback.
	MessageVNetPeerFlowOpen  MessageType = "vnet_peer_flow_open"
	MessageVNetPeerFlowClose MessageType = "vnet_peer_flow_close"
)

// SessionErrorCode identifies a stable session registration or recovery failure.
type SessionErrorCode string

const (
	// SessionErrorClientIDAlreadyOnline indicates an active duplicate client ID.
	SessionErrorClientIDAlreadyOnline SessionErrorCode = "client_id_already_online"
	// SessionErrorClientIDRecoveryPending indicates that registration or recovery is waiting for the current Session lifecycle transition.
	SessionErrorClientIDRecoveryPending SessionErrorCode = "client_id_recovery_pending"
	// SessionErrorResumeSessionMismatch indicates an invalid recovery session ID.
	SessionErrorResumeSessionMismatch SessionErrorCode = "resume_session_mismatch"
	// SessionErrorSessionExpired indicates that recoverable state no longer exists.
	SessionErrorSessionExpired SessionErrorCode = "session_expired"
	// SessionErrorInvalidClientID indicates an invalid client identifier.
	SessionErrorInvalidClientID SessionErrorCode = "invalid_client_id"
	// SessionErrorAuthenticationFailed hides credential and identity failure details.
	SessionErrorAuthenticationFailed SessionErrorCode = "authentication_failed"
	// SessionErrorServerCapacityReached indicates that the server cannot admit another control Session.
	SessionErrorServerCapacityReached SessionErrorCode = "server_capacity_reached"
)

// Envelope is the common control message container.
type Envelope struct {
	Type      MessageType        `json:"type"`
	RequestID string             `json:"request_id,omitempty"`
	Payload   stdjson.RawMessage `json:"payload,omitempty"`
}

// ClientHello advertises capabilities supported by the client.
type ClientHello struct {
	ClientID        string       `json:"client_id"`
	ResumeSessionID string       `json:"resume_session_id,omitempty"`
	Capabilities    []Capability `json:"capabilities"`
}

// ServerHello confirms the session and negotiated capabilities.
type ServerHello struct {
	ServerTimeUnixMS int64          `json:"server_time_unix_ms"`
	ClientID         string         `json:"client_id"`
	ManagementMode   ManagementMode `json:"management_mode"`
	SessionID        string         `json:"session_id"`
	Resumed          bool           `json:"resumed"`
	Capabilities     []Capability   `json:"capabilities"`
}

// Heartbeat carries a monotonically increasing session sequence.
type Heartbeat struct {
	Sequence uint64 `json:"sequence"`
}

// SessionError describes a client registration or recovery rejection.
type SessionError struct {
	Code      SessionErrorCode `json:"code"`
	Message   string           `json:"message"`
	Retryable bool             `json:"retryable"`
}

// CloseReason identifies why an endpoint is intentionally closing a session.
type CloseReason string

const (
	// CloseReasonClientShutdown indicates an intentional client process shutdown.
	CloseReasonClientShutdown CloseReason = "client_shutdown"
)

// CloseSession requests graceful termination of the current control session.
type CloseSession struct {
	SessionID string      `json:"session_id"`
	Reason    CloseReason `json:"reason"`
}

// CloseAck confirms graceful termination of a control session.
type CloseAck struct {
	SessionID string `json:"session_id"`
}

// WriteControl writes one length-limited JSON control frame.
func WriteControl(writer io.Writer, messageType MessageType, payload any) error {
	return WriteControlWithRequestID(writer, messageType, "", payload)
}

// WriteControlWithRequestID writes one control frame with a correlation identifier.
func WriteControlWithRequestID(
	writer io.Writer,
	messageType MessageType,
	requestID string,
	payload any,
) error {
	frame, err := EncodeControl(messageType, requestID, payload)
	if err != nil {
		return err
	}
	return frame.Write(writer)
}

// EncodedControl is an immutable, size-checked envelope awaiting wire admission.
type EncodedControl struct {
	envelope []byte
}

// EncodeControl validates and encodes without holding the connection's write gate.
func EncodeControl(messageType MessageType, requestID string, payload any) (EncodedControl, error) {
	if !validControlName(string(messageType)) {
		return EncodedControl{}, fmt.Errorf("%w: invalid message type", ErrInvalidControlMessage)
	}
	if requestID != "" {
		if err := ValidateControlID(requestID); err != nil {
			return EncodedControl{}, err
		}
	}
	payloadBytes, err := json.ToBytesError(payload)
	if err != nil {
		return EncodedControl{}, fmt.Errorf("encode control payload: %w", err)
	}
	if !isJSONObject(payloadBytes) {
		return EncodedControl{}, fmt.Errorf("%w: control payload must be an object", ErrInvalidControlMessage)
	}
	envelopeBytes, err := json.ToBytesError(Envelope{
		Type:      messageType,
		RequestID: requestID,
		Payload:   payloadBytes,
	})
	if err != nil {
		return EncodedControl{}, fmt.Errorf("encode control envelope: %w", err)
	}
	if len(envelopeBytes) > maxControlPayloadBytes {
		return EncodedControl{}, fmt.Errorf("control payload exceeds %d bytes", maxControlPayloadBytes)
	}

	return EncodedControl{envelope: envelopeBytes}, nil
}

// Size includes the header but excludes transport framing.
func (frame EncodedControl) Size() int {
	if len(frame.envelope) == 0 {
		return 0
	}
	return controlHeaderSize + len(frame.envelope)
}

// Write emits both parts under the caller's exclusive stream ownership.
func (frame EncodedControl) Write(writer io.Writer) error {
	envelopeBytes := frame.envelope
	if len(envelopeBytes) == 0 {
		return ErrInvalidControlMessage
	}
	header := make([]byte, controlHeaderSize)
	copy(header, Magic)
	header[4] = CoreVersion
	header[5] = controlEncodingJSON
	binary.BigEndian.PutUint32(header[8:], uint32(len(envelopeBytes)))
	if err := WriteFull(writer, header, io.ErrShortWrite); err != nil {
		return fmt.Errorf("write control header: %w", err)
	}
	if err := WriteFull(writer, envelopeBytes, io.ErrShortWrite); err != nil {
		return fmt.Errorf("write control payload: %w", err)
	}
	return nil
}

// ReadControl reads and validates one JSON control frame.
func ReadControl(reader io.Reader) (Envelope, error) {
	header := make([]byte, controlHeaderSize)
	if _, err := io.ReadFull(reader, header); err != nil {
		return Envelope{}, err
	}
	if string(header[:4]) != Magic {
		return Envelope{}, fmt.Errorf("%w: invalid control frame magic", ErrInvalidControlMessage)
	}
	if header[4] != CoreVersion {
		return Envelope{}, fmt.Errorf(
			"%w: unsupported control protocol version %d",
			ErrInvalidControlMessage,
			header[4],
		)
	}
	if header[5] != controlEncodingJSON {
		return Envelope{}, fmt.Errorf(
			"%w: unsupported control encoding %d",
			ErrInvalidControlMessage,
			header[5],
		)
	}
	if binary.BigEndian.Uint16(header[6:8]) != 0 {
		return Envelope{}, fmt.Errorf(
			"%w: unsupported control frame flags",
			ErrInvalidControlMessage,
		)
	}

	payloadLength := binary.BigEndian.Uint32(header[8:])
	if payloadLength == 0 || payloadLength > maxControlPayloadBytes {
		return Envelope{}, fmt.Errorf(
			"%w: invalid control payload length %d",
			ErrInvalidControlMessage,
			payloadLength,
		)
	}
	payload := make([]byte, payloadLength)
	if _, err := io.ReadFull(reader, payload); err != nil {
		return Envelope{}, err
	}

	var envelope Envelope
	if err := decodeControlObject(payload, &envelope); err != nil {
		return Envelope{}, err
	}
	if !isJSONObject(envelope.Payload) {
		return Envelope{}, fmt.Errorf("%w: control payload must be an object", ErrInvalidControlMessage)
	}
	if !validControlName(string(envelope.Type)) {
		return Envelope{}, fmt.Errorf("%w: invalid message type", ErrInvalidControlMessage)
	}
	if envelope.RequestID != "" {
		if err := ValidateControlID(envelope.RequestID); err != nil {
			return Envelope{}, fmt.Errorf("%w: %v", ErrInvalidControlMessage, err)
		}
	}
	return envelope, nil
}

// ValidateControlID bounds opaque session, request, binding and link identifiers.
func ValidateControlID(id string) error {
	if id == "" {
		return errors.New("control ID is required")
	}
	if len(id) > maxControlIDBytes {
		return fmt.Errorf("control ID exceeds %d bytes", maxControlIDBytes)
	}
	for index := range len(id) {
		character := id[index]
		if (character >= 'a' && character <= 'z') ||
			(character >= 'A' && character <= 'Z') ||
			(character >= '0' && character <= '9') ||
			character == '-' || character == '_' {
			continue
		}
		return errors.New("control ID must use Base64URL characters without padding")
	}
	return nil
}

// DecodePayload strictly decodes a control message payload.
func DecodePayload(envelope Envelope, destination any) error {
	if !isJSONObject(envelope.Payload) {
		return fmt.Errorf("%w: control payload must be an object", ErrInvalidControlMessage)
	}
	return decodeControlObject(envelope.Payload, destination)
}

func isJSONObject(data []byte) bool {
	data = bytes.TrimSpace(data)
	return len(data) != 0 && data[0] == '{'
}

// Strict decoding rejects duplicate and case-folded names. Keep the existing
// nanosecond representation for time.Duration in Forward UDP settings.
func decodeControlObject(data []byte, destination any) error {
	err := jsonv2.Unmarshal(data, destination, jsonv2.RejectUnknownMembers(true), stdjson.FormatDurationAsNano(true))
	if err == nil {
		return nil
	}
	if request, ok := destination.(*SyncConfiguration); ok {
		if limit := request.declarationLimitError(data, err); limit != nil {
			return limit
		}
	}
	// Decoder errors can contain untrusted field names or payload fragments.
	if errors.Is(err, jsonv2.ErrUnknownName) {
		return fmt.Errorf("%w: unknown field", ErrInvalidControlMessage)
	}
	return fmt.Errorf("%w: invalid JSON or field value", ErrInvalidControlMessage)
}
