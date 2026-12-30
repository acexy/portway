package transport

import (
	"errors"
	"fmt"
	"testing"
)

func TestIsPermanent(t *testing.T) {
	for _, err := range []error{ErrAuthentication, ErrProtocol, fmt.Errorf("connect: %w", ErrProtocol)} {
		if !IsPermanent(err) {
			t.Errorf("expected permanent failure: %v", err)
		}
	}
	if IsPermanent(nil) || IsPermanent(errors.New("network unavailable")) {
		t.Fatal("nil and ordinary network errors must not stop reconnects")
	}
}

func TestPermanentPreservesCause(t *testing.T) {
	t.Parallel()

	cause := errors.New("certificate rejected")
	err := Permanent(cause)
	if !errors.Is(err, ErrPermanent) {
		t.Fatal("Permanent() result does not contain ErrPermanent")
	}
	if !errors.Is(err, cause) {
		t.Fatal("Permanent() result does not preserve its cause")
	}
}
