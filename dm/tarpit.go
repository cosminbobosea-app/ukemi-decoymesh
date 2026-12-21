package main

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"time"
)

const (
	maxTarpitConcurrency = 32
	maxReplayDelayMS     = 2500
)

// replayTarpit applies bounded, non-blocking delay strictly on verified HMAC canary replays.
type replayTarpit struct {
	maxDelay time.Duration
	slots    chan struct{}
	metrics  *metrics
}

func newReplayTarpit(delayMS int, m *metrics) *replayTarpit {
	if delayMS <= 0 {
		return nil
	}
	if delayMS > maxReplayDelayMS {
		delayMS = maxReplayDelayMS
	}
	return &replayTarpit{
		maxDelay: time.Duration(delayMS) * time.Millisecond,
		slots:    make(chan struct{}, maxTarpitConcurrency),
		metrics:  m,
	}
}

// deterministicDelay returns jitter in [maxDelay/2, maxDelay] without global RNG contention.
func deterministicDelay(maxDelay time.Duration, canaryID, path string) time.Duration {
	if maxDelay <= 0 {
		return 0
	}
	half := maxDelay / 2
	span := maxDelay - half
	if span <= 0 {
		return maxDelay
	}
	h := sha256.Sum256([]byte(canaryID + "|" + path))
	v := binary.BigEndian.Uint64(h[:8])
	return half + time.Duration(v%uint64(span+1))
}

// wait acquires a bounded slot without queuing and sleeps with context cancellation.
func (t *replayTarpit) wait(ctx context.Context, canaryID, path string) bool {
	if t == nil || t.maxDelay <= 0 {
		return false
	}
	select {
	case t.slots <- struct{}{}:
		defer func() { <-t.slots }()
	default:
		t.metrics.incTarpitBypassed()
		return false
	}
	timer := time.NewTimer(deterministicDelay(t.maxDelay, canaryID, path))
	defer timer.Stop()
	select {
	case <-timer.C:
		t.metrics.incTarpitDelayed()
		return true
	case <-ctx.Done():
		return false
	}
}
