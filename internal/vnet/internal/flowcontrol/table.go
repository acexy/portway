package flowcontrol

import (
	"context"
	"iter"
	"runtime"
	"sync"
	"time"
)

const (
	tableBatchSize   = 128
	tableShrinkPeak  = 1024
	tableShrinkDelay = 30 * time.Second
)

// Table holds endpoint flows under the owner's mutex. During compaction new
// writes go to current, and each key exists in only one generation.
type Table[K comparable, V any] struct {
	current  map[K]V
	draining map[K]V
	peak     int
	lowSince time.Time
	sweeping bool
}

func (t *Table[K, V]) Len() int { return len(t.current) + len(t.draining) }

func (t *Table[K, V]) Get(key K) (V, bool) {
	value, ok := t.current[key]
	if !ok && t.draining != nil {
		value, ok = t.draining[key]
	}
	return value, ok
}

func (t *Table[K, V]) Set(key K, value V) {
	if t.current == nil {
		t.current = make(map[K]V)
	}
	if t.draining != nil {
		delete(t.draining, key)
	}
	t.current[key] = value
}

func (t *Table[K, V]) Delete(key K) {
	// Only deletion can hide a spike between sweeps. Refreshes need no accounting.
	if t.aboveLowWater() {
		t.lowSince = time.Time{}
	}
	delete(t.current, key)
	if t.draining != nil {
		delete(t.draining, key)
	}
}

// All is for atomic owner operations such as revocation and shutdown.
// Visit current first: updates can move a draining key into current.
func (t *Table[K, V]) All() iter.Seq2[K, V] {
	return func(yield func(K, V) bool) {
		for key, value := range t.current {
			if !yield(key, value) {
				return
			}
		}
		for key, value := range t.draining {
			if !yield(key, value) {
				return
			}
		}
	}
}

func (t *Table[K, V]) Clear() {
	// A suspended sweep may still hold an iterator over either map.
	if t.sweeping {
		clear(t.current)
		clear(t.draining)
	}
	t.current = nil
	t.draining = nil
	t.peak = 0
	t.lowSince = time.Time{}
}

func (t *Table[K, V]) aboveLowWater() bool {
	size := t.Len()
	t.peak = max(t.peak, size)
	return size > t.peak/4
}

func (t *Table[K, V]) readyToShrink(now time.Time) bool {
	if t.aboveLowWater() || t.peak < tableShrinkPeak {
		t.lowSince = time.Time{}
		return false
	}
	if t.lowSince.IsZero() {
		t.lowSince = now
	}
	return now.Sub(t.lowSince) >= tableShrinkDelay
}

// Sweep acquires mu itself. Visit runs under mu and may update or delete the
// current key. Go map iteration skips unvisited entries deleted between batches.
func (t *Table[K, V]) Sweep(mu sync.Locker, now time.Time, visit func(K, V)) {
	mu.Lock()
	defer mu.Unlock()
	if t.sweeping {
		return
	}
	t.sweeping = true
	source := t.current
	if t.readyToShrink(now) {
		t.draining = source
		t.current = nil
		t.lowSince = time.Time{}
		t.peak = 0
	}
	checked := 0
	for key, value := range source {
		visit(key, value)
		if t.draining != nil {
			if survivor, ok := source[key]; ok {
				t.Set(key, survivor)
			}
		}
		checked++
		if checked == tableBatchSize {
			checked = 0
			mu.Unlock()
			runtime.Gosched()
			mu.Lock()
		}
	}
	t.draining = nil
	t.sweeping = false
	t.readyToShrink(now)
}

// RunSweep schedules at most one sweep per tick and exits with the endpoint.
func RunSweep(ctx context.Context, sweep func(time.Time)) {
	ticker := time.NewTicker(time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case now := <-ticker.C:
			sweep(now)
		}
	}
}
