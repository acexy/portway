package token

import (
	"context"
	"fmt"
	"net"
	"time"

	"github.com/acexy/portway/internal/authentication"
	"github.com/acexy/portway/internal/protocol"
	"github.com/acexy/portway/internal/transport"
)

// DialToken establishes a token-authenticated encrypted TCP connection.
func DialToken(ctx context.Context, address string, token string, role protocol.Role) (transport.Stream, error) {
	if token == "" {
		return nil, ErrAuthentication
	}
	rawConnection, err := (&net.Dialer{Timeout: 5 * time.Second}).DialContext(ctx, "tcp", address)
	if err != nil {
		return nil, fmt.Errorf("dial %q: %w", address, err)
	}
	stopContextClose := context.AfterFunc(ctx, func() {
		rawConnection.Close()
	})
	secureConnection, err := clientTokenHandshake(ctx, rawConnection, token, role)
	if !stopContextClose() {
		return nil, ctx.Err()
	}
	if err != nil {
		rawConnection.Close()
		return nil, err
	}
	return secureConnection, nil
}

// AcceptToken authenticates a TCP connection when its declared role is allowed.
func AcceptToken(
	ctx context.Context,
	rawConnection net.Conn,
	credentials *authentication.Store,
	allowedRoles ...protocol.Role,
) (transport.Stream, protocol.Role, authentication.Context, error) {
	stopContextClose := context.AfterFunc(ctx, func() {
		rawConnection.Close()
	})
	secureConnection, role, authenticationContext, err := serverTokenHandshake(
		ctx, rawConnection, credentials, allowedRoles,
	)
	if !stopContextClose() {
		return nil, protocol.RoleUnknown, authentication.Context{}, ctx.Err()
	}
	if err != nil {
		return nil, protocol.RoleUnknown, authentication.Context{}, err
	}
	return secureConnection, role, authenticationContext, nil
}
