package main

import (
	"context"
	"sync"
	"testing"
	"time"

	"github.com/irisariuan/snakey-protocol/internal/testkit"
)

func TestWatchWake(t *testing.T) {
	var (
		mu   sync.Mutex
		now  = time.Unix(1_800_000_000, 0)
		gaps = make(chan time.Duration, 4)
	)
	clock := func() time.Time {
		mu.Lock()
		defer mu.Unlock()
		return now
	}
	jump := func(d time.Duration) {
		mu.Lock()
		now = now.Add(d)
		mu.Unlock()
	}
	const tick = 20 * time.Millisecond
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go watchWake(ctx, clock, tick, func(gap time.Duration) { gaps <- gap })

	// A clock that keeps normal time, or runs a little late, is not a wake.
	for range 5 {
		time.Sleep(tick)
		jump(tick + tick/2)
	}
	select {
	case g := <-gaps:
		t.Fatalf("a wake of %v was reported on a steady clock", g)
	default:
	}
	// The machine was away for a minute.
	jump(time.Minute)
	select {
	case g := <-gaps:
		if g < 50*time.Second || g > 70*time.Second {
			t.Fatalf("gap = %v, want about a minute", g)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("a one minute jump was not noticed")
	}
}

func TestHeldDeviceDropsWithoutASession(t *testing.T) {
	dev := testkit.NewDevice(16)
	defer dev.Close()
	h := hold(dev)

	// No session: packets are taken off the interface and thrown away.
	for i := range 600 {
		dev.In <- make([]byte, 100+i%7)
	}
	deadline := time.Now().Add(2 * time.Second)
	for len(dev.In) > 0 && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	if len(dev.In) != 0 {
		t.Fatal("the held device stopped reading while no session was up")
	}

	// A new session must not be handed packets from before it existed.
	ctx, cancel := context.WithCancel(context.Background())
	v := h.view(ctx, true, false, true)
	// An IPv6 packet has no place in an IPv4-only session.
	dev.In <- append([]byte{0x60}, make([]byte, 99)...)
	fresh := make([]byte, 333)
	fresh[0] = 0x45
	dev.In <- fresh
	buf := make([]byte, 2000)
	if n, err := v.Read(buf); err != nil || n != 333 {
		t.Fatalf("first packet of the new session: %d bytes, %v", n, err)
	}
	// Writes go to the interface.
	v.Write([]byte{1, 2, 3})
	if p := <-dev.Out; len(p) != 3 {
		t.Fatal("write did not reach the interface")
	}
	// Ending the session ends its reads, and the interface stays usable.
	cancel()
	if _, err := v.Read(buf); err == nil {
		t.Fatal("read on an ended session returned a packet")
	}
	v2 := h.view(context.Background(), true, false, true)
	dev.In <- append([]byte{0x45}, make([]byte, 43)...)
	if n, err := v2.Read(buf); err != nil || n != 44 {
		t.Fatalf("next session: %d bytes, %v", n, err)
	}
}
