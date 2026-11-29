package transport

import (
	"bufio"
	crand "crypto/rand"
	"errors"
	"math/rand/v2"
	"net"
	"slices"
	"sync"
)

// Sudoku (ported from BackPack / Xray-core finalmask/sudoku) transforms an encrypted
// Noise NNpsk0 Stealth stream into 100% printable ASCII text (6 bits per byte in 0x40..0x7e
// or '\n' for 0x7f, '?' marker, and 2%-8% randomized space/punctuation padding 0x20..0x3e).
// This bypasses firewalls that drop high-entropy or non-ASCII encrypted streams.

const (
	sudokuMarker   = 0x3f // '?' terminates an unaligned write
	sudokuChunk    = 16 << 10
	sudokuPadMin   = 2
	sudokuPadMax   = 8
	sudokuReadSize = 32 << 10

	sudokuIsPad    = -1
	sudokuIsMarker = -2
	sudokuIsBad    = -3
)

func sudokuGroup(g byte) byte {
	b := 0x40 | (g & 0x3f)
	if b == 0x7f {
		return '\n'
	}
	return b
}

type sudokuAlphabet struct {
	chars  [64]byte
	pad    []byte
	marker byte
	kinds  [256]int8
}

func newSudokuAlphabet(chars [64]byte, pad []byte, marker byte) *sudokuAlphabet {
	a := &sudokuAlphabet{chars: chars, pad: pad, marker: marker}
	for b := range a.kinds {
		a.kinds[b] = sudokuIsBad
	}
	for _, b := range pad {
		a.kinds[b] = sudokuIsPad
	}
	a.kinds[marker] = sudokuIsMarker
	for g, b := range chars {
		a.kinds[b] = int8(g)
	}
	return a
}

var sudokuText = func() *sudokuAlphabet {
	var chars [64]byte
	for g := range chars {
		chars[g] = sudokuGroup(byte(g))
	}
	var pad []byte
	for b := byte(0x20); b < sudokuMarker; b++ {
		pad = append(pad, b)
	}
	return newSudokuAlphabet(chars, pad, sudokuMarker)
}()

type sudokuEncoder struct {
	a         *sudokuAlphabet
	rng       *rand.Rand
	padChance int
	untilPad  int
}

func newSudokuEncoder() *sudokuEncoder {
	var seed [32]byte
	_, _ = crand.Read(seed[:])
	rng := rand.New(rand.NewChaCha8(seed))
	return &sudokuEncoder{
		a:         sudokuText,
		rng:       rng,
		padChance: sudokuPadMin + rng.IntN(sudokuPadMax-sudokuPadMin+1),
	}
}

func (e *sudokuEncoder) pad(out []byte) []byte {
	if e.untilPad > 0 {
		e.untilPad--
		return out
	}
	e.untilPad = e.rng.IntN(200 / e.padChance)
	return append(out, e.a.pad[e.rng.IntN(len(e.a.pad))])
}

func (e *sudokuEncoder) encode(out, p []byte) []byte {
	out = slices.Grow(out, len(p)/3*4+8+len(p)*e.padChance/50)
	put := func(g uint32) {
		if e.untilPad > 0 {
			e.untilPad--
		} else {
			out = e.pad(out)
		}
		out = append(out, e.a.chars[g&0x3f])
	}
	i := 0
	for ; i+3 <= len(p); i += 3 {
		v := uint32(p[i])<<16 | uint32(p[i+1])<<8 | uint32(p[i+2])
		if e.untilPad >= 4 {
			e.untilPad -= 4
			c := &e.a.chars
			out = append(out, c[v>>18&0x3f], c[v>>12&0x3f], c[v>>6&0x3f], c[v&0x3f])
			continue
		}
		put(v >> 18)
		put(v >> 12)
		put(v >> 6)
		put(v)
	}
	switch len(p) - i {
	case 1:
		v := uint32(p[i])
		put(v >> 2)
		put(v << 4)
		out = append(out, e.a.marker)
	case 2:
		v := uint32(p[i])<<8 | uint32(p[i+1])
		put(v >> 10)
		put(v >> 4)
		put(v << 2)
		out = append(out, e.a.marker)
	}
	return e.pad(out)
}

type sudokuDecoder struct {
	a        *sudokuAlphabet
	bitBuf   uint32
	bitCount uint
}

var errSudokuByte = errors.New("sudoku: non-alphabet byte")

func (d *sudokuDecoder) decode(out, in []byte) ([]byte, error) {
	out = slices.Grow(out, len(in)*3/4+1)
	a := d.a
	if a == nil {
		a = sudokuText
	}
	buf, n := d.bitBuf, d.bitCount
	for _, b := range in {
		switch k := a.kinds[b]; {
		case k >= 0:
			buf = buf<<6 | uint32(k)
			n += 6
			if n >= 8 {
				n -= 8
				out = append(out, byte(buf>>n))
				buf &= 1<<n - 1
			}
		case k == sudokuIsMarker:
			buf, n = 0, 0
		case k == sudokuIsBad:
			d.bitBuf, d.bitCount = buf, n
			return out, errSudokuByte
		}
	}
	d.bitBuf, d.bitCount = buf, n
	return out, nil
}

type sudokuConn struct {
	net.Conn

	rmu     sync.Mutex
	r       *bufio.Reader
	in      []byte
	pending []byte
	dec     sudokuDecoder

	wmu sync.Mutex
	enc *sudokuEncoder
	out []byte
}

func newSudokuConn(c net.Conn) *sudokuConn {
	return &sudokuConn{
		Conn: c,
		r:    bufio.NewReaderSize(c, sudokuReadSize),
		in:   make([]byte, sudokuReadSize),
		enc:  newSudokuEncoder(),
	}
}

func (s *sudokuConn) NetConn() net.Conn { return s.Conn }

func (s *sudokuConn) Read(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	s.rmu.Lock()
	defer s.rmu.Unlock()
	for len(s.pending) == 0 {
		n, err := s.r.Read(s.in)
		if n > 0 {
			var derr error
			if s.pending, derr = s.dec.decode(s.pending[:0], s.in[:n]); derr != nil {
				return 0, derr
			}
		}
		if err != nil {
			if len(s.pending) > 0 {
				break
			}
			return 0, err
		}
	}
	n := copy(p, s.pending)
	s.pending = s.pending[:copy(s.pending, s.pending[n:])]
	return n, nil
}

func (s *sudokuConn) Write(p []byte) (int, error) {
	s.wmu.Lock()
	defer s.wmu.Unlock()
	written := 0
	for len(p) > 0 {
		chunk := p
		if len(chunk) > sudokuChunk {
			chunk = chunk[:sudokuChunk]
		}
		s.out = s.enc.encode(s.out[:0], chunk)
		if _, err := s.Conn.Write(s.out); err != nil {
			return written, err
		}
		written += len(chunk)
		p = p[len(chunk):]
	}
	return written, nil
}

func (s *sudokuConn) CloseWrite() error {
	if cw, ok := s.Conn.(interface{ CloseWrite() error }); ok {
		return cw.CloseWrite()
	}
	return errors.ErrUnsupported
}

// VerifySudokuInitiator decodes initial printable-ASCII wire bytes and checks whether
// they carry a valid Stealth NNpsk0 or HMAC token handshake header for password.
func VerifySudokuInitiator(password string, data []byte) bool {
	if len(data) < 20 {
		return false
	}
	var dec sudokuDecoder
	decoded, err := dec.decode(nil, data)
	if err != nil || len(decoded) < 14 {
		return false
	}
	return VerifyStealthInitiator(password, decoded) || VerifyTCPInitiator(password, decoded)
}

// DialSudokuCarrier dials TCP via dialCtx, wraps the connection in the printable ASCII Sudoku
// appearance layer, and applies optional inner encryption ("stealth" default, "xor", or "none").
func DialSudokuCarrier(dialCtx CarrierDialer, password string, encMode ...string) (net.Conn, error) {
	conn, err := dialCtx()
	if err != nil {
		return nil, err
	}
	TuneTCPConn(conn)
	enc := ""
	if len(encMode) > 0 {
		enc = encMode[0]
	}
	return HandshakeInnerStreamClient(newSudokuConn(conn), enc, password, true, false)
}

// InspectSudokuTraffic inspects an incoming connection on Entry for a Sudoku-masked handshake.
func InspectSudokuTraffic(conn net.Conn, password string, hasUserForwarder bool, encMode ...string) (InspectAction, net.Conn, error) {
	enc := ""
	if len(encMode) > 0 {
		enc = encMode[0]
	}
	if !hasUserForwarder {
		sConn, err := HandshakeInnerStreamServer(newSudokuConn(conn), enc, password, true, false)
		if err != nil {
			_ = conn.Close()
			return ActionDPIProbe, nil, err
		}
		return ActionReverseCarrier, sConn, nil
	}
	// When sharing a port with a user forwarder, peek up to 256 bytes cleanly first so non-Sudoku bytes
	// are preserved intact for user forwarding rather than failing inside sudokuDecoder.
	buf := make([]byte, 256)
	n, err := conn.Read(buf)
	if err != nil && n == 0 {
		_ = conn.Close()
		return ActionDPIProbe, nil, err
	}
	if !VerifySudokuInitiator(password, buf[:n]) {
		return ActionUserClient, NewPrefixConn(conn, buf[:n]), nil
	}
	sConn, err := HandshakeInnerStreamServer(newSudokuConn(NewPrefixConn(conn, buf[:n])), enc, password, true, false)
	if err != nil {
		_ = conn.Close()
		return ActionDPIProbe, nil, err
	}
	return ActionReverseCarrier, sConn, nil
}
