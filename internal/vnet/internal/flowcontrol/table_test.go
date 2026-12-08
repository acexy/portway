package flowcontrol

import (
	"sync"
	"testing"
	"time"
)

func TestTableShrinksAfterSustainedLowOccupancy(t *testing.T) {
	var mu sync.Mutex
	var table Table[int, int]
	now := time.Unix(100, 0)
	for key := range tableShrinkPeak {
		table.Set(key, key)
	}
	keepQuarter := func(key, _ int) {
		if key >= tableShrinkPeak/4 {
			table.Delete(key)
		}
	}
	table.Sweep(&mu, now, keepQuarter)
	table.Sweep(&mu, now.Add(tableShrinkDelay-time.Second), keepQuarter)
	if table.peak != tableShrinkPeak {
		t.Fatal("short idle period shrank the table")
	}
	// Even a brief spike between sweeps restarts the grace period.
	table.Set(tableShrinkPeak, 1)
	table.Delete(tableShrinkPeak)
	now = now.Add(tableShrinkDelay)
	table.Sweep(&mu, now, keepQuarter)
	if table.peak != tableShrinkPeak {
		t.Fatal("growth did not restart the grace period")
	}
	table.Sweep(&mu, now.Add(tableShrinkDelay), keepQuarter)
	if table.peak != tableShrinkPeak/4 || table.Len() != tableShrinkPeak/4 {
		t.Fatalf("compacted table size %d, peak %d", table.Len(), table.peak)
	}
	for key := range tableShrinkPeak/4 {
		if value, ok := table.Get(key); !ok || value != key {
			t.Fatalf("lost surviving key %d", key)
		}
	}
}

type pauseFirstUnlock struct {
	*sync.Mutex
	paused chan struct{}
	resume chan struct{}
	once   sync.Once
}

func (lock *pauseFirstUnlock) Unlock() {
	lock.Mutex.Unlock()
	lock.once.Do(func() {
		close(lock.paused)
		<-lock.resume
	})
}

func TestTableCompactionAcceptsConcurrentOwnerChanges(t *testing.T) {
	var mu sync.Mutex
	var table Table[int, int]
	now := time.Unix(100, 0)
	for key := range 4096 {
		table.Set(key, key)
	}
	table.Sweep(&mu, now, func(key, _ int) {
		if key >= 1024 {
			table.Delete(key)
		}
	})
	// Pause at the actual batch boundary so packet writes race neither the
	// test setup nor the iterator, exactly as they would under the owner lock.
	lock := &pauseFirstUnlock{Mutex: &mu, paused: make(chan struct{}), resume: make(chan struct{})}
	done := make(chan struct{})
	checked := 0
	go func() {
		defer close(done)
		table.Sweep(lock, now.Add(tableShrinkDelay), func(_, _ int) { checked++ })
	}()
	<-lock.paused
	mu.Lock()
	if table.draining == nil || checked != tableBatchSize {
		t.Errorf("expected compaction to yield after one batch, visited %d", checked)
	}
	for key, value := range table.All() {
		if key%2 == 0 {
			table.Delete(key)
		} else {
			table.Set(key, value+1)
		}
	}
	table.Set(5000, 42)
	mu.Unlock()
	close(lock.resume)
	<-done
	if table.Len() != 513 || table.draining != nil {
		t.Fatalf("unexpected size or retained old table: %d", table.Len())
	}
	for key := range 1024 {
		value, exists := table.Get(key)
		if exists != (key%2 != 0) || (exists && value != key+1) {
			t.Fatalf("unexpected key %d: %d, %v", key, value, exists)
		}
	}
	if value, ok := table.Get(5000); !ok || value != 42 {
		t.Fatal("lost new flow")
	}
}

func TestTableReleasesEmptyStorage(t *testing.T) {
	var mu sync.Mutex
	var table Table[int, int]
	now := time.Unix(100, 0)
	for range 3 {
		for key := range tableShrinkPeak {
			table.Set(key, key)
		}
		remove := func(key, _ int) { table.Delete(key) }
		table.Sweep(&mu, now, remove)
		now = now.Add(tableShrinkDelay)
		table.Sweep(&mu, now, remove)
		if table.current != nil || table.draining != nil || table.peak != 0 {
			t.Fatal("empty table retained peak storage")
		}
	}
}

func TestTableClearRetiresAnInProgressSweep(t *testing.T) {
	var mu sync.Mutex
	var table Table[int, int]
	now := time.Unix(100, 0)
	for key := range 4096 {
		table.Set(key, key)
	}
	table.Sweep(&mu, now, func(key, _ int) {
		if key >= 1024 {
			table.Delete(key)
		}
	})
	lock := &pauseFirstUnlock{Mutex: &mu, paused: make(chan struct{}), resume: make(chan struct{})}
	done := make(chan struct{})
	go func() {
		defer close(done)
		table.Sweep(lock, now.Add(tableShrinkDelay), func(_, _ int) {})
	}()
	<-lock.paused
	mu.Lock()
	table.Clear()
	table.Set(1, 42)
	mu.Unlock()
	close(lock.resume)
	<-done
	if value, ok := table.Get(1); !ok || value != 42 || table.Len() != 1 {
		t.Fatal("retired sweep changed the replacement table")
	}
}
