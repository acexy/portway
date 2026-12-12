package control

import (
	"crypto/rand"
	"encoding/base64"
	"fmt"
)

// NewID generates an opaque 128-bit Session, Request, Binding or Link ID.
// Authorization tickets have a separate lifetime and entropy requirement.
func NewID() (string, error) {
	var value [16]byte
	if _, err := rand.Read(value[:]); err != nil {
		return "", fmt.Errorf("generate control ID: %w", err)
	}
	return base64.RawURLEncoding.EncodeToString(value[:]), nil
}
