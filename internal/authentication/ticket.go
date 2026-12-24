package authentication

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"fmt"
)

const ticketBytes = 32

// TicketDigest is the only ticket material retained by a pending binding.
type TicketDigest [sha256.Size]byte

func NewTicket() (string, TicketDigest, error) {
	var ticket [ticketBytes]byte
	if _, err := rand.Read(ticket[:]); err != nil {
		return "", TicketDigest{}, fmt.Errorf("generate binding ticket: %w", err)
	}
	return base64.RawURLEncoding.EncodeToString(ticket[:]), sha256.Sum256(ticket[:]), nil
}

// ValidTicket checks a received offer before the client opens any resources.
func ValidTicket(encoded string) bool {
	_, valid := decodeTicket(encoded)
	return valid
}

// DigestTicket rejects noncanonical encodings before entering a broker lock.
func DigestTicket(encoded string) (TicketDigest, bool) {
	ticket, valid := decodeTicket(encoded)
	if !valid {
		return TicketDigest{}, false
	}
	return sha256.Sum256(ticket[:]), true
}

func decodeTicket(encoded string) ([ticketBytes]byte, bool) {
	var ticket [ticketBytes]byte
	if len(encoded) != base64.RawURLEncoding.EncodedLen(len(ticket)) {
		return ticket, false
	}
	n, err := base64.RawURLEncoding.Strict().Decode(ticket[:], []byte(encoded))
	return ticket, err == nil && n == len(ticket)
}

func (digest TicketDigest) Equal(other TicketDigest) bool {
	return subtle.ConstantTimeCompare(digest[:], other[:]) == 1
}
