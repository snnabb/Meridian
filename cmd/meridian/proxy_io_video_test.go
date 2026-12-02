package main

import (
	"bytes"
	"errors"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"
)

func TestMainVideoStreamWritersSkipQuotaAndPacing(t *testing.T) {
	payload := bytes.Repeat([]byte("x"), 64<<10)
	tests := []struct {
		name  string
		write func(quota *trafficQuotaState, written *atomic.Int64) (int, error)
	}{
		{
			name: "metered writer",
			write: func(quota *trafficQuotaState, written *atomic.Int64) (int, error) {
				writer := &meteredWriter{ResponseWriter: httptest.NewRecorder(), written: written, quota: quota, bypassLimits: true}
				return writer.Write(payload)
			},
		},
		{
			name: "paced rate-limited writer",
			write: func(quota *trafficQuotaState, written *atomic.Int64) (int, error) {
				writer := &rateLimitedWriter{ResponseWriter: httptest.NewRecorder(), bytesPerSec: 1024, written: written, quota: quota, bypassLimits: true, start: time.Now()}
				return writer.Write(payload)
			},
		},
		{
			name: "paced tunnel writer",
			write: func(quota *trafficQuotaState, written *atomic.Int64) (int, error) {
				var sink bytes.Buffer
				writer := &tunnelWriter{dst: &sink, counter: written, bytesPerSec: 1024, quota: quota, bypassLimits: true, start: time.Now()}
				return writer.Write(payload)
			},
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			quota := newQuotaForRegressionTest(t, 100)
			var written atomic.Int64
			began := time.Now()
			n, err := test.write(quota, &written)
			if err != nil || n != len(payload) {
				t.Fatalf("write = (%d, %v), want (%d, nil)", n, err, len(payload))
			}
			if elapsed := time.Since(began); elapsed > 2*time.Second {
				t.Fatalf("write took %v, want the speed limit bypassed", elapsed)
			}
			quota.mu.Lock()
			usage := quota.usage
			quota.mu.Unlock()
			if usage != 0 {
				t.Fatalf("quota usage = %d, want 0", usage)
			}
			if got := written.Load(); got != int64(len(payload)) {
				t.Fatalf("written = %d, want %d", got, len(payload))
			}
		})
	}
}

func TestBypassResponseLimitsMarksSiteWriters(t *testing.T) {
	rateLimited := &rateLimitedWriter{ResponseWriter: httptest.NewRecorder(), bytesPerSec: 1024}
	bypassResponseLimits(rateLimited)
	if !rateLimited.bypassLimits {
		t.Fatal("rate-limited writer still limited")
	}
	metered := &meteredWriter{ResponseWriter: httptest.NewRecorder()}
	bypassResponseLimits(metered)
	if !metered.bypassLimits {
		t.Fatal("metered writer still limited")
	}
}

func TestRateLimitedWriterStillEnforcesLimitsWithoutBypass(t *testing.T) {
	quota := newQuotaForRegressionTest(t, 100)
	var written atomic.Int64
	writer := &rateLimitedWriter{ResponseWriter: httptest.NewRecorder(), bytesPerSec: 1024, written: &written, quota: quota, start: time.Now().Add(-time.Second)}
	_, err := writer.Write(make([]byte, 1024))
	if !errors.Is(err, errTrafficQuotaExceeded) {
		t.Fatalf("write error = %v, want quota exceeded", err)
	}
	quota.mu.Lock()
	usage := quota.usage
	quota.mu.Unlock()
	if usage != 100 {
		t.Fatalf("quota usage = %d, want 100", usage)
	}
	if got := written.Load(); got != 100 {
		t.Fatalf("written = %d, want 100", got)
	}
}
