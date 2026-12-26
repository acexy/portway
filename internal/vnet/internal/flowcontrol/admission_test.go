package flowcontrol

import (
	"errors"
	"net/netip"
	"testing"
	"time"

	packetdata "github.com/acexy/portway/internal/vnet/packet"
)

func TestReleasedFlowDoesNotResetRateAndBucketsExpire(t *testing.T) {
	var admission Admission
	flow := packetdata.Flow{SourceIP: netip.MustParseAddr("172.20.0.2"), DestinationIP: netip.MustParseAddr("172.20.0.3")}
	now := time.Unix(100, 0)
	for range NewFlowBurst {
		if err := admission.Admit(flow, now, 1); err != nil {
			t.Fatal(err)
		}
		admission.Release(flow.SourceIP, flow.DestinationIP)
	}
	if err := admission.Admit(flow, now, 1); !errors.Is(err, ErrFlowRate) {
		t.Fatalf("release bypassed rate: %v", err)
	}
	flow.DestinationIP = netip.MustParseAddr("172.20.0.4")
	if err := admission.Admit(flow, now, 1); !errors.Is(err, ErrFlowCapacity) {
		t.Fatalf("unbounded bucket count: %v", err)
	}
	if err := admission.Admit(flow, now.Add(3*time.Second), 1); err != nil {
		t.Fatalf("idle bucket did not expire: %v", err)
	}
}

func TestAdmissionCleansIdlePairsInBatches(t *testing.T) {
	const limit = cleanupBatchSize + 2
	var admission Admission
	now := time.Unix(100, 0)
	flow := packetdata.Flow{SourceIP: netip.MustParseAddr("172.20.0.2")}
	for i := range limit {
		flow.DestinationIP = netip.AddrFrom4([4]byte{172, 20, byte(1 + i/256), byte(i)})
		if err := admission.Admit(flow, now, limit); err != nil {
			t.Fatal(err)
		}
		if i < limit-1 {
			admission.Release(flow.SourceIP, flow.DestinationIP)
		}
	}
	for i := range 2 {
		if err := admission.Admit(flow, now.Add(time.Duration(3+i)*time.Second), limit); err != nil {
			t.Fatal(err)
		}
		remaining := len(admission.pairs)
		if (i == 0 && (remaining < limit-cleanupBatchSize || remaining == limit)) || (i == 1 && remaining != 1) {
			t.Fatalf("batch %d left %d buckets", i, remaining)
		}
		if admission.Count(flow.SourceIP, flow.DestinationIP) != i+2 {
			t.Fatal("cleanup lost active flows")
		}
	}
}
