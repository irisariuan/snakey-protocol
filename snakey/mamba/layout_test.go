package mamba

import (
	"testing"
	"unsafe"
)

// What the sender writes (the counter), what the receiver writes (the
// window and its lock) and what both only read (the ciphers) must be a
// cache line apart: a field moved to the wrong group would bring the
// slow-down back without any other test failing.
func TestKeysGroupsAreACacheLineApart(t *testing.T) {
	var k keys
	line := unsafe.Sizeof(linePad{})
	if line < 64 {
		t.Fatalf("linePad is %d bytes, under the 64 of common cache lines", line)
	}
	ctr := unsafe.Offsetof(k.sendCtr)
	// What ends before the counter, and what starts after it.
	before := map[string]uintptr{
		"send":   unsafe.Offsetof(k.send) + unsafe.Sizeof(k.send),
		"recv":   unsafe.Offsetof(k.recv) + unsafe.Sizeof(k.recv),
		"born":   unsafe.Offsetof(k.born) + unsafe.Sizeof(k.born),
		"rev":    unsafe.Offsetof(k.rev) + unsafe.Sizeof(k.rev),
		"from":   unsafe.Offsetof(k.from) + unsafe.Sizeof(k.from),
		"peerRx": unsafe.Offsetof(k.peerRx) + unsafe.Sizeof(k.peerRx),
	}
	after := map[string]uintptr{
		"win":    unsafe.Offsetof(k.win),
		"window": unsafe.Offsetof(k.window),
	}
	for name, end := range before {
		if end > ctr || ctr-end < line {
			t.Errorf("%s ends at byte %d, less than a cache line (%d) before sendCtr at %d", name, end, line, ctr)
		}
	}
	ctrEnd := ctr + unsafe.Sizeof(k.sendCtr)
	for name, start := range after {
		if start < ctrEnd || start-ctrEnd < line {
			t.Errorf("%s starts at byte %d, less than a cache line (%d) after sendCtr, which ends at %d", name, start, line, ctrEnd)
		}
	}
	// Nothing else may sit between the pads: a new field there would be
	// next to the counter and in none of the lists above.
	if got, want := unsafe.Offsetof(k.win), ctrEnd+line; got != want {
		t.Errorf("win starts at byte %d, want %d: only a pad between it and sendCtr", got, want)
	}
	if gap := ctr - line - before["peerRx"]; gap >= 8 {
		t.Errorf("%d bytes between peerRx and the pad before sendCtr: only alignment belongs there", gap)
	}
	if got, want := unsafe.Offsetof(k.window), unsafe.Offsetof(k.win)+unsafe.Sizeof(k.win); got != want {
		t.Errorf("window starts at byte %d, want %d: nothing between win and window", got, want)
	}
	// The window must also be last: a field after it would share its line.
	if end, n := unsafe.Offsetof(k.window)+unsafe.Sizeof(k.window), unsafe.Sizeof(k); n-end >= unsafe.Alignof(k) {
		t.Errorf("keys is %d bytes but window ends at byte %d: only alignment belongs after it", n, end)
	}
	if n := unsafe.Sizeof(k); n > 1024 {
		t.Errorf("keys is %d bytes", n)
	}
}
