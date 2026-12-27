package transport

import (
	"bytes"
	"testing"
)

func TestL3FragmentReassemblyWithReusedBuffer(t *testing.T) {
	aead, err := NewL3PacketCodec("test-fragment-password")
	if err != nil {
		t.Fatal(err)
	}

	// Large enough to trigger userspace fragmentation (wire > maxL3OuterPayload).
	rawIP := make([]byte, 1400)
	rawIP[0] = 0x45 // IPv4, IHL 5
	for i := 20; i < len(rawIP); i++ {
		rawIP[i] = byte(i * 31)
	}

	frames, err := SealL3GREFragments(aead, 12345, rawIP)
	if err != nil {
		t.Fatal(err)
	}
	if len(frames) < 2 {
		t.Fatalf("expected fragmented output, got %d frame(s)", len(frames))
	}

	r := NewL3FragmentReassembler()
	// Simulate the raw read loop reusing one buffer: write frame 0, copy frame 1
	// over the same buffer, and only then feed frame 1. Without an internal copy,
	// the pending chunk 0 would be corrupted.
	shared := make([]byte, 65535)
	var out []byte
	for i, f := range frames {
		copy(shared, f)
		pkt, err := r.ProcessFrame(aead, shared[:len(f)])
		if err != nil {
			t.Fatalf("frame %d: %v", i, err)
		}
		if i < len(frames)-1 {
			if pkt != nil {
				t.Fatalf("frame %d: expected nil while incomplete", i)
			}
			continue
		}
		out = pkt
	}
	if !bytes.Equal(out, rawIP) {
		t.Fatalf("reassembled packet mismatch: got %d bytes want %d", len(out), len(rawIP))
	}
}
