package tcp

import (
	"bytes"
	"context"
	"errors"
	"io"
	"syscall"
	"testing"
)

func TestCopyStreamPreservesPrefixAndTail(t *testing.T) {
	for _, size := range []int{0, 1, initialCopySize - 1, initialCopySize, initialCopySize + 1, 1 << 20} {
		payload := bytes.Repeat([]byte{0x57}, size)
		var output bytes.Buffer
		written, err := copyStream(&output, bytes.NewReader(payload))
		if err != nil || written != int64(size) || !bytes.Equal(output.Bytes(), payload) {
			t.Fatalf("size %d: copied %d bytes, error %v", size, written, err)
		}
	}
}

func TestCopyStreamPreservesFailureAcrossBufferSwitch(t *testing.T) {
	for _, size := range []int{1, initialCopySize, initialCopySize + 1} {
		source := io.MultiReader(bytes.NewReader(make([]byte, size)), failingReader{})
		written, err := copyStream(io.Discard, source)
		if written != int64(size) || !errors.Is(err, io.ErrUnexpectedEOF) {
			t.Fatalf("size %d: copied %d bytes, error %v", size, written, err)
		}
	}
}

type failingReader struct{}

func (failingReader) Read([]byte) (int, error) { return 0, io.ErrUnexpectedEOF }

func TestForwardResultPreservesDirection(t *testing.T) {
	result := forwardResult(
		copyResult{leftToRight: false, bytes: 23},
		copyResult{leftToRight: true, bytes: 17},
	)
	if result.LeftToRightBytes != 17 || result.RightToLeftBytes != 23 {
		t.Fatalf("unexpected forward result: %+v", result)
	}
}

func TestCloseReasonClassifiesExpectedNetworkErrors(t *testing.T) {
	testCases := []struct {
		name   string
		ctx    context.Context
		err    error
		reason string
	}{
		{name: "reset", ctx: context.Background(), err: syscall.ECONNRESET, reason: "connection_reset"},
		{name: "broken pipe", ctx: context.Background(), err: syscall.EPIPE, reason: "broken_pipe"},
		{name: "unknown", ctx: context.Background(), err: errors.New("unknown"), reason: "stream_error"},
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	testCases = append(testCases, struct {
		name   string
		ctx    context.Context
		err    error
		reason string
	}{name: "cancelled", ctx: ctx, err: context.Canceled, reason: "link_cancelled"})

	for _, testCase := range testCases {
		t.Run(testCase.name, func(t *testing.T) {
			if reason := CloseReason(testCase.ctx, testCase.err); reason != testCase.reason {
				t.Fatalf("expected %q, got %q", testCase.reason, reason)
			}
		})
	}
}
