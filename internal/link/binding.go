package link

import (
	"context"
	"errors"
	"fmt"
	"net"
	"sync"
	"time"

	"github.com/acexy/portway/internal/authentication"
	"github.com/acexy/portway/internal/protocol"
)

func (broker *Broker) Bind(
	ctx context.Context,
	connection net.Conn,
	binding protocol.BindLink,
	authenticationContext authentication.Context,
) error {
	return broker.BindGuarded(ctx, connection, binding, authenticationContext, nil, nil)
}

// BindGuarded releases the publication barrier before any I/O or callbacks.
func (broker *Broker) BindGuarded(
	ctx context.Context,
	connection net.Conn,
	binding protocol.BindLink,
	authenticationContext authentication.Context,
	onActivated func(),
	guard authentication.BindingGuard,
) error {
	digest, valid := authentication.DigestTicket(binding.Ticket)
	if !valid {
		return broker.rejectBinding(connection, binding.LinkID, protocol.LinkErrorInvalidBinding)
	}
	release, err := guard.Enter()
	if err != nil {
		return err
	}
	broker.mutex.Lock()
	pending := broker.pending[binding.LinkID]
	if pending != nil && !time.Now().Before(pending.expiresAt) {
		broker.removePendingLocked(pending)
		broker.mutex.Unlock()
		release()
		pending.finishCancellation(context.DeadlineExceeded)
		return broker.rejectBinding(connection, binding.LinkID, protocol.LinkErrorInvalidBinding)
	}
	if pending == nil ||
		pending.target.ClientID != binding.ClientID ||
		pending.target.SessionID != binding.SessionID ||
		pending.target.TrafficType != TrafficType(binding.ProxyType) ||
		pending.target.BindingID != binding.BindingID ||
		pending.target.Authentication != authenticationContext ||
		(binding.Direction != protocol.LinkDirectionProxy && binding.Direction != protocol.LinkDirectionForward) ||
		pending.target.Direction != binding.Direction ||
		!digest.Equal(pending.ticketDigest) {
		broker.mutex.Unlock()
		release()
		return broker.rejectBinding(connection, binding.LinkID, protocol.LinkErrorInvalidBinding)
	}
	broker.removePendingLocked(pending)
	pending.timer.Stop()
	linkContext, cancelLink := context.WithCancel(ctx)
	managed := newManagedLinkConnection(connection)
	managed.cancel = cancelLink
	if pending.ready != nil {
		// Pool eviction must return quota before another dial retries admission.
		id := binding.LinkID
		managed.release = func() { broker.finish(id) }
	}
	broker.active[binding.LinkID] = &brokerActiveLink{
		target:     pending.target,
		connection: managed,
	}
	broker.incrementActiveLocked(pending.target)
	broker.mutex.Unlock()
	release()
	if pending.ready == nil {
		defer broker.finish(binding.LinkID)
	}
	defer managed.Close()
	stopContextClose := context.AfterFunc(linkContext, func() { managed.Close() })
	defer stopContextClose()
	// Promotion consumes the timer, so pre-delivery failures must notify the
	// original owner explicitly. No handler or ready receiver owns the stream yet.
	failDelivery := func(err error) error {
		managed.Close()
		if pending.onCancel != nil {
			pending.onCancel(binding.LinkID)
		}
		if pending.ready != nil {
			pending.ready <- linkOpenResult{err: err}
		}
		return err
	}
	if onActivated != nil {
		onActivated()
	}
	if pending.handlerFactory != nil {
		handler, cleanup, prepareError := pending.handlerFactory(linkContext)
		if cleanup != nil {
			defer cleanup()
		}
		if prepareError != nil {
			code := protocol.LinkErrorLocalDialFailed
			if pending.target.Direction == protocol.LinkDirectionForward {
				code = protocol.LinkErrorTargetDialFailed
			}
			rejectionError := broker.rejectBinding(
				connection,
				binding.LinkID,
				code,
			)
			return failDelivery(fmt.Errorf("prepare data link target: %w: %v", rejectionError, prepareError))
		}
		pending.handler = handler
	}

	if err := protocol.WriteControl(connection, protocol.MessageBindResult, protocol.BindResult{
		LinkID: binding.LinkID,
		Status: protocol.LinkStatusAccepted,
	}); err != nil {
		return failDelivery(err)
	}
	if err := connection.SetDeadline(time.Time{}); err != nil {
		return failDelivery(err)
	}
	if err := linkContext.Err(); err != nil {
		return failDelivery(err)
	}
	if pending.target.Reservation != nil {
		pending.target.Reservation.Activate()
	}

	if pending.handler != nil {
		err = pending.handler(linkContext, binding.LinkID, managed)
		managed.Close()
	} else {
		pending.ready <- linkOpenResult{connection: managed}
		select {
		case <-managed.done:
		case <-ctx.Done():
			managed.Close()
		}
	}
	return err
}

func (broker *Broker) rejectBinding(
	connection net.Conn,
	linkID string,
	code protocol.LinkErrorCode,
) error {
	_ = protocol.WriteControl(connection, protocol.MessageBindResult, protocol.BindResult{
		LinkID: linkID,
		Status: protocol.LinkStatusRejected,
		Error:  &code,
	})
	return fmt.Errorf("bind data link: %s", code)
}

func (broker *Broker) finish(linkID string) {
	broker.mutex.Lock()
	active := broker.active[linkID]
	if active != nil {
		delete(broker.active, linkID)
		broker.decrementActiveLocked(active.target)
	}
	broker.mutex.Unlock()
	if active != nil && active.target.Reservation != nil {
		active.target.Reservation.Close()
	}
}

type managedLinkConnection struct {
	net.Conn
	once    sync.Once
	done    chan struct{}
	cancel  context.CancelFunc
	release func()
}

func newManagedLinkConnection(connection net.Conn) *managedLinkConnection {
	return &managedLinkConnection{Conn: connection, done: make(chan struct{})}
}

func (connection *managedLinkConnection) Close() error {
	var err error
	connection.once.Do(func() {
		if connection.cancel != nil {
			connection.cancel()
		}
		err = connection.Conn.Close()
		if connection.release != nil {
			connection.release()
		}
		close(connection.done)
	})
	return err
}

func (connection *managedLinkConnection) CloseWrite() error {
	closeWriter, ok := connection.Conn.(interface{ CloseWrite() error })
	if !ok {
		return errors.New("link connection does not support half-close")
	}
	return closeWriter.CloseWrite()
}
