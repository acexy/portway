package udp

import (
	"encoding/binary"
	"fmt"
	"io"
	"sync"

	"github.com/acexy/portway/internal/protocol"
)

const maxReusablePayload = 2 * 1024

// DatagramQueue has one producer per association. The consumer may take
// a packet while the producer is reserving bytes for the next one.
type DatagramQueue struct {
	packets chan QueuedDatagram
	lease   *AssociationLease
	mutex   sync.Mutex
	spare   []byte
}

// QueuedDatagram owns a complete frame until its single synchronous write.
type QueuedDatagram struct {
	frame []byte
	owner *DatagramQueue
}

func NewDatagramQueue(capacity int, lease *AssociationLease) *DatagramQueue {
	return &DatagramQueue{packets: make(chan QueuedDatagram, capacity), lease: lease}
}

func (queue *DatagramQueue) Packets() <-chan QueuedDatagram {
	return queue.packets
}

// Enqueue copies borrowed socket data once. Only payload bytes count
// against the queue budget, and each packet has its own framing storage.
func (queue *DatagramQueue) Enqueue(payload []byte) bool {
	if len(queue.packets) == cap(queue.packets) || !queue.lease.ReserveQueue(len(payload)) {
		return false
	}
	size := frameHeaderSize + len(payload)
	var frame []byte
	if len(payload) <= maxReusablePayload {
		queue.mutex.Lock()
		frame, queue.spare = queue.spare, nil
		queue.mutex.Unlock()
	}
	if cap(frame) < size {
		// Avoid reallocating for every small increase in datagram length.
		capacity := max(size, min(2*cap(frame), frameHeaderSize+maxReusablePayload))
		frame = make([]byte, size, capacity)
	}
	frame = frame[:size]
	binary.BigEndian.PutUint32(frame, uint32(len(payload)))
	copy(frame[frameHeaderSize:], payload)
	queue.packets <- QueuedDatagram{frame: frame, owner: queue}
	return true
}

// Payload is borrowed only until Write returns.
func (packet QueuedDatagram) Payload() []byte {
	return packet.frame[frameHeaderSize:]
}

// Write returns storage only after the stream has finished using the frame.
func (packet QueuedDatagram) Write(writer io.Writer, maxSize int) error {
	if size := len(packet.Payload()); size > maxSize {
		return fmt.Errorf("%w: payload length %d exceeds %d", ErrInvalidFrame, size, maxSize)
	}
	if err := protocol.WriteFull(writer, packet.frame, io.ErrNoProgress); err != nil {
		return err
	}
	if cap(packet.frame) <= frameHeaderSize+maxReusablePayload {
		queue := packet.owner
		queue.mutex.Lock()
		queue.spare = packet.frame
		queue.mutex.Unlock()
	}
	return nil
}
