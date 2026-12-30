package token

import (
	"crypto/aes"
	"crypto/cipher"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"sync"
	"time"

	"github.com/acexy/portway/internal/protocol"
	"github.com/acexy/portway/internal/transport"
)

const (
	recordHeaderSize   = 12
	maxRecordPlaintext = 64 * 1024
)

var _ transport.Stream = (*secureConnection)(nil)

type secureConnection struct {
	net.Conn
	readAEAD             cipher.AEAD
	writeAEAD            cipher.AEAD
	readMutex            sync.Mutex
	writeMutex           sync.Mutex
	readSequence         uint64
	writeSequence        uint64
	readError            error
	writeError           error
	readBuffer           []byte
	readCiphertextBuffer []byte
	writeBuffer          []byte
	readUsage            recordUsage
	writeUsage           recordUsage
}

func newSecureConnection(
	rawConnection net.Conn,
	readKey []byte,
	writeKey []byte,
) (*secureConnection, error) {
	readAEAD, err := newAEAD(readKey)
	if err != nil {
		return nil, err
	}
	writeAEAD, err := newAEAD(writeKey)
	if err != nil {
		return nil, err
	}
	return &secureConnection{
		Conn: rawConnection, readAEAD: readAEAD, writeAEAD: writeAEAD,
	}, nil
}

func newAEAD(key []byte) (cipher.AEAD, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, fmt.Errorf("create AES cipher: %w", err)
	}
	authenticatedEncryption, err := cipher.NewGCM(block)
	if err != nil {
		return nil, fmt.Errorf("create AES-GCM: %w", err)
	}
	return authenticatedEncryption, nil
}

// CloseWrite propagates a write half-close after all encrypted writes complete.
func (connection *secureConnection) CloseWrite() error {
	connection.writeMutex.Lock()
	defer connection.writeMutex.Unlock()
	if connection.writeError != nil {
		return connection.writeError
	}
	halfCloser, ok := connection.Conn.(interface{ CloseWrite() error })
	if !ok {
		return errors.New("underlying transport does not support CloseWrite")
	}
	return halfCloser.CloseWrite()
}

func (connection *secureConnection) Read(destination []byte) (int, error) {
	connection.readMutex.Lock()
	defer connection.readMutex.Unlock()
	if len(destination) == 0 {
		return 0, nil
	}
	if connection.readError != nil {
		return 0, connection.readError
	}
	if len(connection.readBuffer) == 0 {
		if err := connection.readRecord(); err != nil {
			return 0, err
		}
	}
	copied := copy(destination, connection.readBuffer)
	connection.readBuffer = connection.readBuffer[copied:]
	return copied, nil
}

func (connection *secureConnection) Write(source []byte) (int, error) {
	connection.writeMutex.Lock()
	defer connection.writeMutex.Unlock()
	if connection.writeError != nil {
		return 0, connection.writeError
	}
	written := 0
	for len(source) > 0 {
		chunkSize := min(len(source), maxRecordPlaintext)
		if err := connection.writeRecord(source[:chunkSize]); err != nil {
			// A partial record cannot be retried: its nonce has already been used.
			connection.writeError = err
			_ = connection.Conn.Close()
			return written, err
		}
		written += chunkSize
		source = source[chunkSize:]
	}
	return written, nil
}

func (connection *secureConnection) readRecord() (err error) {
	consumed := false
	defer func() {
		if err != nil && consumed {
			// Only untouched record boundaries permit EOF or timeout recovery.
			connection.readError = err
			_ = connection.Conn.Close()
		}
	}()
	var header [recordHeaderSize]byte
	read, err := io.ReadFull(connection.Conn, header[:])
	consumed = read > 0
	if err != nil {
		return err
	}
	ciphertextLength := binary.BigEndian.Uint32(header[:4])
	sequence := binary.BigEndian.Uint64(header[4:])
	if sequence != connection.readSequence {
		return fmt.Errorf("%w: expected record sequence %d, got %d", ErrProtocol, connection.readSequence, sequence)
	}
	maxCiphertextLength := uint32(maxRecordPlaintext + connection.readAEAD.Overhead())
	if ciphertextLength <= uint32(connection.readAEAD.Overhead()) ||
		ciphertextLength > maxCiphertextLength {
		return fmt.Errorf("%w: invalid record length %d", ErrProtocol, ciphertextLength)
	}
	// The last slice was consumed before readRecord was entered. Drop even
	// the empty view so it cannot retain a replaced buffer on read failure.
	connection.readBuffer = nil
	connection.readCiphertextBuffer = connection.readUsage.resize(
		connection.readCiphertextBuffer,
		int(ciphertextLength),
	)
	ciphertext := connection.readCiphertextBuffer
	if _, err := io.ReadFull(connection.Conn, ciphertext); err != nil {
		if err == io.EOF {
			return io.ErrUnexpectedEOF
		}
		return err
	}
	nonce := recordNonce(connection.readSequence)
	// The previous record has been fully consumed under readMutex. Open
	// permits exact overlap and no plaintext is published on failure.
	plaintext, err := connection.readAEAD.Open(
		ciphertext[:0], nonce[:], ciphertext, header[:],
	)
	if err != nil {
		return fmt.Errorf("%w: %v", ErrRecordAuthentication, err)
	}
	if connection.readSequence == math.MaxUint64 {
		return fmt.Errorf("%w: read sequence exhausted", ErrProtocol)
	}
	connection.readSequence++
	connection.readBuffer = plaintext
	return nil
}

func (connection *secureConnection) writeRecord(plaintext []byte) error {
	if connection.writeSequence == math.MaxUint64 {
		return fmt.Errorf("%w: write sequence exhausted", ErrProtocol)
	}
	ciphertextLength := len(plaintext) + connection.writeAEAD.Overhead()
	connection.writeBuffer = connection.writeUsage.resize(
		connection.writeBuffer,
		recordHeaderSize+ciphertextLength,
	)
	header := connection.writeBuffer[:recordHeaderSize]
	binary.BigEndian.PutUint32(header[:4], uint32(ciphertextLength))
	binary.BigEndian.PutUint64(header[4:], connection.writeSequence)
	nonce := recordNonce(connection.writeSequence)
	connection.writeBuffer = connection.writeAEAD.Seal(
		header, nonce[:], plaintext, header,
	)
	if err := protocol.WriteFull(connection.Conn, connection.writeBuffer, io.ErrShortWrite); err != nil {
		return err
	}
	connection.writeSequence++
	return nil
}

func recordNonce(sequence uint64) [12]byte {
	var nonce [12]byte
	binary.BigEndian.PutUint64(nonce[4:], sequence)
	return nonce
}

const (
	largeRecordBuffer = 32 * 1024
	smallRecordBuffer = 4 * 1024
	smallRecordCount  = 16
	smallRecordPeriod = 30 * time.Second
)

// Each direction observes its own usage under the existing record lock.
type recordUsage struct {
	since time.Time
	count uint8
}

func (usage *recordUsage) resize(buffer []byte, length int) []byte {
	if cap(buffer) >= largeRecordBuffer {
		switch {
		case length > smallRecordBuffer:
			if usage.count != 0 {
				*usage = recordUsage{}
			}
		case usage.count == 0:
			usage.since = time.Now()
			usage.count = 1
		default:
			if usage.count < smallRecordCount {
				usage.count++
			}
			if usage.count == smallRecordCount && time.Since(usage.since) >= smallRecordPeriod {
				*usage = recordUsage{}
				return make([]byte, length, smallRecordBuffer)
			}
		}
	}
	if cap(buffer) < length {
		return make([]byte, length)
	}
	return buffer[:length]
}
