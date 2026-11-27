package domain

import (
	"bytes"
	"net"
	"sync"
	"testing"
	"time"
)

func TestTraceIDGeneratorFormat(t *testing.T) {
	g := newTraceIDGenerator(
		bytes.NewReader(make([]byte, 32)),
		func() time.Time { return time.Unix(1, 2) },
	)
	traceID, err := g.NewTraceID(net.ParseIP("192.0.2.10"))
	if err != nil {
		t.Fatal(err)
	}
	if !ValidTraceID(traceID) {
		t.Fatalf("invalid trace id %q", traceID)
	}
	if bytes.Contains([]byte(traceID), []byte("192.0.2.10")) {
		t.Fatal("trace id exposed node ip")
	}
}

func TestTraceIDGeneratorConcurrentUniqueness(t *testing.T) {
	g := NewTraceIDGenerator()
	const count = 2000
	ids := make(chan string, count)
	var wg sync.WaitGroup
	for range count {
		wg.Add(1)
		go func() {
			defer wg.Done()
			id, err := g.NewTraceID(net.ParseIP("2001:db8::1"))
			if err != nil {
				t.Errorf("NewTraceID: %v", err)
				return
			}
			ids <- id
		}()
	}
	wg.Wait()
	close(ids)
	seen := make(map[string]struct{}, count)
	for id := range ids {
		if _, exists := seen[id]; exists {
			t.Fatalf("duplicate trace id %s", id)
		}
		seen[id] = struct{}{}
	}
	if len(seen) != count {
		t.Fatalf("generated %d IDs, want %d", len(seen), count)
	}
}

func TestUTCTenMinuteSlotDoesNotContainDate(t *testing.T) {
	first := utcTenMinuteSlot(time.Date(2026, 10, 15, 13, 27, 59, 0, time.FixedZone("UTC+8", 8*60*60)))
	second := utcTenMinuteSlot(time.Date(2036, 3, 2, 13, 29, 0, 0, time.FixedZone("UTC+8", 8*60*60)))
	if first != 32 || second != first {
		t.Fatalf("slots = %d, %d", first, second)
	}
	if first > 143 {
		t.Fatalf("slot out of range: %d", first)
	}
}
