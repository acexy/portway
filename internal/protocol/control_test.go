package protocol

import (
	"bytes"
	"encoding/binary"
	"errors"
	"io"
	"strings"
	"testing"
	"time"

	"github.com/acexy/portway/internal/limits"
)

func TestReadControlRejectsInvalidHeaderBeforeReadingBody(t *testing.T) {
	for _, test := range []struct {
		name   string
		mutate func([]byte)
	}{
		{"magic", func(header []byte) { header[0]++ }},
		{"version", func(header []byte) { header[4]++ }},
		{"encoding", func(header []byte) { header[5]++ }},
		{"flags", func(header []byte) { header[7] = 1 }},
		{"empty", func(header []byte) { binary.BigEndian.PutUint32(header[8:], 0) }},
		{"oversized", func(header []byte) { binary.BigEndian.PutUint32(header[8:], maxControlPayloadBytes+1) }},
	} {
		t.Run(test.name, func(t *testing.T) {
			header := make([]byte, controlHeaderSize)
			copy(header, Magic)
			header[4], header[5] = CoreVersion, controlEncodingJSON
			binary.BigEndian.PutUint32(header[8:], 1)
			test.mutate(header)
			// No body is supplied: invalid headers must fail before body I/O.
			if _, err := ReadControl(bytes.NewReader(header)); !errors.Is(err, ErrInvalidControlMessage) {
				t.Fatalf("invalid header error = %v", err)
			}
		})
	}
}

func TestControlJSONAndTruncatedFrameBoundaries(t *testing.T) {
	for _, body := range []string{
		`{"type":"ping","payload":{},"unknown":1}`,
		`{"type":"ping","payload":{}} {}`,
		`{"type":"ping","payload":{}} garbage`,
		`{"payload":{}}`,
		`{"type":"bad\nname","payload":{}}`,
		`{"type":"` + strings.Repeat("x", 65) + `","payload":{}}`,
		`{"type":"ping","type":"pong","payload":{}}`,
		`{"TYPE":"ping","payload":{}}`,
		`{"type":"ping"}`,
		`{"type":"ping","payload":null}`,
		`{"type":"ping","payload":[]}`,
		"{\"type\":\"\xff\",\"payload\":{}}",
		`{"type":"ping","request_id":"invalid id","payload":{}}`,
	} {
		var frame bytes.Buffer
		if err := WriteControl(&frame, MessagePing, Heartbeat{Sequence: 1}); err != nil {
			t.Fatal(err)
		}
		header := append([]byte(nil), frame.Bytes()[:controlHeaderSize]...)
		binary.BigEndian.PutUint32(header[8:], uint32(len(body)))
		if _, err := ReadControl(bytes.NewReader(append(header, body...))); !errors.Is(err, ErrInvalidControlMessage) {
			t.Fatalf("invalid envelope accepted: %v", err)
		}
	}
	for _, payload := range []string{
		`{"sequence":1} {}`, `{"sequence":1} garbage`, "", "null",
		`{"Sequence":1}`, `{"sequence":1,"sequence":2}`, `{"sequence":1,"unexpected":true}`,
	} {
		var heartbeat Heartbeat
		if err := DecodePayload(Envelope{Type: MessagePing, Payload: []byte(payload)}, &heartbeat); !errors.Is(err, ErrInvalidControlMessage) {
			t.Fatalf("invalid payload accepted: %v", err)
		}
	}
	var frame bytes.Buffer
	if err := WriteControl(&frame, MessagePing, Heartbeat{Sequence: 1}); err != nil {
		t.Fatal(err)
	}
	for _, length := range []int{controlHeaderSize - 1, frame.Len() - 1} {
		if _, err := ReadControl(bytes.NewReader(frame.Bytes()[:length])); !errors.Is(err, io.ErrUnexpectedEOF) {
			t.Fatalf("truncated frame error = %v", err)
		}
	}
}

func TestDecodePayloadBoundsControlArrays(t *testing.T) {
	for _, test := range []struct {
		payload any
		field   string
		limit   int
	}{
		{&ClientHello{}, "capabilities", maxCapabilities},
		{&ServerHello{}, "capabilities", maxCapabilities},
		{&SyncConfigurationResult{}, "proxies", limits.HardMaxBindingsPerClient},
		{&SyncConfigurationResult{}, "forwards", limits.HardMaxBindingsPerClient},
		{&ManagedConfigPrepare{}, "proxies", limits.HardMaxBindingsPerClient},
		{&ManagedConfigPrepare{}, "forwards", limits.HardMaxBindingsPerClient},
		{&ManagedConfigActivate{}, "forwards", limits.HardMaxBindingsPerClient},
		{&VNetPeerOffer{}, "candidates", VNetMaximumPeerCandidates},
		{&VNetPeerOffer{}, "inbound_tcp", VNetMaximumPeerPortRanges},
		{&VNetPeerOffer{}, "inbound_udp", VNetMaximumPeerPortRanges},
	} {
		// Empty elements isolate the decoder's count limit from semantic validation.
		decode := func(count int) error {
			items := strings.Repeat("null,", count-1) + "null"
			return DecodePayload(Envelope{Payload: []byte(`{"` + test.field + `":[` + items + `]}`)}, test.payload)
		}
		if err := decode(test.limit); err != nil {
			t.Fatalf("%T.%s at limit: %v", test.payload, test.field, err)
		}
		if err := decode(test.limit + 1); !errors.Is(err, ErrInvalidControlMessage) {
			t.Errorf("%T.%s over limit: %v", test.payload, test.field, err)
		}
	}
}

func TestControlFrameRoundTrip(t *testing.T) {
	t.Parallel()

	var buffer bytes.Buffer
	expected := Heartbeat{Sequence: 42}
	if err := WriteControl(&buffer, MessagePing, expected); err != nil {
		t.Fatalf("write control frame: %v", err)
	}

	if version := buffer.Bytes()[4]; version != 1 {
		t.Fatalf("wire version = %d, want 1", version)
	}
	envelope, err := ReadControl(&buffer)
	if err != nil {
		t.Fatalf("read control frame: %v", err)
	}
	if envelope.Type != MessagePing {
		t.Fatalf("unexpected message type: %s", envelope.Type)
	}

	var actual Heartbeat
	if err := DecodePayload(envelope, &actual); err != nil {
		t.Fatalf("decode heartbeat: %v", err)
	}
	if actual != expected {
		t.Fatalf("unexpected heartbeat: %#v", actual)
	}
}

func TestControlIDBoundsAndRequestEncoding(t *testing.T) {
	valid := strings.Repeat("a", maxControlIDBytes)
	if err := ValidateControlID(valid); err != nil {
		t.Fatalf("valid request ID rejected: %v", err)
	}
	for _, invalid := range []string{"", valid + "a", "has space", "padded="} {
		if err := ValidateControlID(invalid); err == nil {
			t.Fatalf("invalid request ID %q was accepted", invalid)
		}
	}
	var buffer bytes.Buffer
	if err := WriteControlWithRequestID(
		&buffer,
		MessagePing,
		strings.Repeat("x", maxControlIDBytes+1),
		Heartbeat{},
	); err == nil {
		t.Fatal("oversized request ID was written")
	}
}

func TestForwardTimeoutWireUnits(t *testing.T) {
	const payload = `{"name":"dns","type":"udp","binding_id":"test","generation":2,"udp":{"association_idle_timeout":3000000000,"link_write_timeout":250000000}}`
	var activated ForwardBindingActivated
	if err := DecodePayload(Envelope{Type: MessageForwardBindingActivated, Payload: []byte(payload)}, &activated); err != nil {
		t.Fatal(err)
	}
	if activated.UDP == nil || activated.UDP.AssociationIdleTimeout != 3*time.Second || activated.UDP.LinkWriteTimeout != 250*time.Millisecond {
		t.Fatal("Forward timeouts must use nanoseconds")
	}
}

func TestManagedConfigurationDigestIsStableAndSensitive(t *testing.T) {
	proxies := []ManagedProxy{{
		Name:       "ssh",
		Type:       ProxyTypeTCP,
		LocalIP:    "127.0.0.1",
		LocalPort:  22,
		RemotePort: 22022,
	}}
	first, err := ManagedConfigurationDigest(proxies, []ManagedForward{})
	if err != nil {
		t.Fatal(err)
	}
	second, err := ManagedConfigurationDigest(append([]ManagedProxy(nil), proxies...), []ManagedForward{})
	if err != nil {
		t.Fatal(err)
	}
	if first != second {
		t.Fatal("equivalent managed configurations produced different digests")
	}
	withForward, err := ManagedConfigurationDigest(proxies, []ManagedForward{{Name: "database", Type: ForwardTypeTCP}})
	if err != nil || withForward == first {
		t.Fatalf("Forward declaration did not affect digest: %v", err)
	}
	proxies[0].RemotePort++
	changed, err := ManagedConfigurationDigest(proxies, []ManagedForward{})
	if err != nil {
		t.Fatal(err)
	}
	if changed == first {
		t.Fatal("changed managed configuration retained the previous digest")
	}
}

type frameWriteFunc func([]byte) (int, error)

func (write frameWriteFunc) Write(data []byte) (int, error) { return write(data) }

func TestWriteFullHandlesShortAndStalledWriters(t *testing.T) {
	var buffer bytes.Buffer
	partial := frameWriteFunc(func(data []byte) (int, error) { return buffer.Write(data[:1]) })
	if err := WriteFull(partial, []byte("frame"), io.ErrShortWrite); err != nil || buffer.String() != "frame" {
		t.Fatalf("partial writes: %q, %v", buffer.String(), err)
	}
	stalled := frameWriteFunc(func([]byte) (int, error) { return 0, nil })
	for _, want := range []error{io.ErrShortWrite, io.ErrUnexpectedEOF, io.ErrNoProgress} {
		if err := WriteFull(stalled, []byte{1}, want); err != want {
			t.Fatalf("stalled writer: %v, want %v", err, want)
		}
	}
	calls := 0
	failed := frameWriteFunc(func([]byte) (int, error) { calls++; return 1, io.ErrClosedPipe })
	if err := WriteFull(failed, []byte{1, 2}, io.ErrShortWrite); err != io.ErrClosedPipe || calls != 1 {
		t.Fatalf("failed writer: %v after %d calls", err, calls)
	}
}
