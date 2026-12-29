package core

import (
	"io"
	"testing"

	"github.com/xtls/xray-core/common/buf"
)

type stubMultiReader struct {
	mb   buf.MultiBuffer
	done bool
}

func (s *stubMultiReader) ReadMultiBuffer() (buf.MultiBuffer, error) {
	if s.done {
		return nil, io.EOF
	}
	s.done = true
	mb := s.mb
	s.mb = nil
	return mb, nil
}

// TLS reads small record headers before the payload; Read must never discard
// the untouched remainder of a buffer when dst is smaller than the buffered data.
func TestLinkReaderPreservesRemainder(t *testing.T) {
	data := []byte("0123456789abcdef")
	r := &linkReader{reader: &stubMultiReader{mb: buf.MultiBuffer{
		buf.FromBytes(data[:10]),
		buf.FromBytes(data[10:]),
	}}}

	var got []byte
	for len(got) < len(data) {
		p := make([]byte, 3)
		n, err := r.Read(p)
		if err != nil {
			t.Fatalf("unexpected read error after %d bytes: %v", len(got), err)
		}
		got = append(got, p[:n]...)
	}
	if string(got) != string(data) {
		t.Fatalf("got %q, want %q", got, data)
	}
	if _, err := r.Read(make([]byte, 4)); err != io.EOF {
		t.Fatalf("expected EOF after draining data, got %v", err)
	}
}

func TestLinkReaderReadsAcrossBuffers(t *testing.T) {
	r := &linkReader{reader: &stubMultiReader{mb: buf.MultiBuffer{
		buf.FromBytes([]byte("abc")),
		buf.FromBytes([]byte("defgh")),
	}}}
	p := make([]byte, 7)
	n, err := r.Read(p)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if n != 7 || string(p[:n]) != "abcdefg" {
		t.Fatalf("got n=%d data=%q, want abcdefg", n, p[:n])
	}
	rest := make([]byte, 8)
	n, err = r.Read(rest)
	if err != nil {
		t.Fatalf("unexpected second read error: %v", err)
	}
	if n != 1 || string(rest[:n]) != "h" {
		t.Fatalf("got n=%d data=%q, want h", n, rest[:n])
	}
}
