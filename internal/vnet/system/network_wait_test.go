package system

import (
	"context"
	"errors"
	"testing"
	"testing/synctest"
	"time"
)

func TestNetworkInspectionWait(t *testing.T) {
	for _, test := range []struct {
		name     string
		wait     func(context.Context, func(context.Context) error) error
		retry    error
		timeout  time.Duration
		category error
	}{
		{"conflict", waitForNetworkConflicts, ErrForeignResource, networkCleanupTimeout, ErrForeignResource},
		{"configuration", waitForNetworkConfiguration, errors.New("address not ready"), networkConfigurationTimeout, ErrNetworkNotReady},
	} {
		t.Run(test.name+"/recovery", func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				started := time.Now()
				calls := 0
				err := test.wait(t.Context(), func(ctx context.Context) error {
					if deadline, ok := ctx.Deadline(); !ok || deadline != started.Add(test.timeout) {
						t.Fatalf("inspection deadline = %v", deadline)
					}
					calls++
					if calls == 1 {
						return test.retry
					}
					return nil
				})
				if err != nil || calls != 2 || time.Since(started) != networkInspectionInterval {
					t.Fatalf("calls=%d elapsed=%v error=%v", calls, time.Since(started), err)
				}
			})
		})
		t.Run(test.name+"/timeout", func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				started := time.Now()
				failure := errors.New("inspection process terminated")
				calls := 0
				err := test.wait(t.Context(), func(ctx context.Context) error {
					calls++
					if calls == 1 {
						return test.retry
					}
					// Platform commands may return a process error after cancellation.
					<-ctx.Done()
					return failure
				})
				if time.Since(started) != test.timeout || !errors.Is(err, context.DeadlineExceeded) ||
					!errors.Is(err, test.category) || !errors.Is(err, failure) || errors.Is(err, ErrStateMismatch) {
					t.Fatalf("elapsed=%v error=%v", time.Since(started), err)
				}
			})
		})
		t.Run(test.name+"/cancel", func(t *testing.T) {
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			calls := 0
			err := test.wait(ctx, func(context.Context) error {
				calls++
				cancel()
				return test.retry
			})
			if calls != 1 || !errors.Is(err, context.Canceled) || errors.Is(err, test.category) {
				t.Fatalf("calls=%d error=%v", calls, err)
			}
		})
	}
}

func TestNetworkConflictWaitStopsOnInspectionFailure(t *testing.T) {
	failure := errors.New("route snapshot failed")
	calls := 0
	err := waitForNetworkConflicts(context.Background(), func(context.Context) error {
		calls++
		return failure
	})
	if !errors.Is(err, failure) || calls != 1 {
		t.Fatalf("calls=%d error=%v", calls, err)
	}
}

func TestNetworkConditionDeadline(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithTimeout(t.Context(), time.Millisecond)
		defer cancel()
		err := waitForNetworkCondition(ctx, func() (bool, error) { return false, nil })
		if !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("persistent state escaped deadline: %v", err)
		}
	})
}
