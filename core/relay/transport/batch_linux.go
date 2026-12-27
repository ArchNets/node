//go:build linux

package transport

import (
	"encoding/binary"
	"errors"
	"net"
	"sync"
	"sync/atomic"
	"unsafe"

	"golang.org/x/sys/unix"
)

// PacketBatchConn is an optional capability of a datagram carrier: moving many
// datagrams in one syscall. Receivers use recvmmsg (which blocks exactly like a
// single read until the first datagram, then takes whatever else arrived) and
// senders use sendmmsg or UDP_SEGMENT (GSO) when a batch of equal-sized frames
// is ready. Callers fall back to one-by-one operations when a carrier does not
// implement this interface.
type PacketBatchConn interface {
	ReadBatch(bufs [][]byte, sizes []int, froms []net.Addr) (int, error)
	WriteBatch(bufs [][]byte, to net.Addr) (int, error)
}

const udpSegmentCmsg = 103 // UDP_SEGMENT (Linux 4.18+)
const maxGSOSegments = 32

type mmsghdr struct {
	Hdr unix.Msghdr
	Len uint32
}

// batchUDPConn wraps a plain UDP socket with recvmmsg/sendmmsg and GSO support.
type batchUDPConn struct {
	*net.UDPConn
	ipv4 bool

	gsoDisabled atomic.Bool
	gsoBuf      []byte
	gsoOOB      []byte

	rxMu    sync.Mutex
	rxMsgs  []mmsghdr
	rxIovs  []unix.Iovec
	rxNames []unix.RawSockaddrInet4

	txMu    sync.Mutex
	txMsgs  []mmsghdr
	txIovs  []unix.Iovec
	txName  unix.RawSockaddrInet4
	gsoMu   sync.Mutex
	gsoData []byte
}

func newBatchUDPConn(u *net.UDPConn) *batchUDPConn {
	c := &batchUDPConn{UDPConn: u}
	if la, ok := u.LocalAddr().(*net.UDPAddr); ok && la != nil && la.IP != nil {
		// An "udp" listener with a nil/empty bind host comes back as the IPv6
		// unspecified address (::), a dual-stack socket. sockaddr_in cannot be
		// used on it; keep the safe one-by-one path unless the socket is truly
		// IPv4 (which openBaseUDPPacketConn requests explicitly when no host is set).
		c.ipv4 = la.IP.To4() != nil
	} else {
		c.ipv4 = false
	}
	return c
}

func udpAddrToV4(a net.Addr) (*net.UDPAddr, [4]byte, bool) {
	ua, ok := a.(*net.UDPAddr)
	if !ok || ua == nil || ua.Port <= 0 || ua.Port > 65535 {
		return nil, [4]byte{}, false
	}
	ip4 := ua.IP.To4()
	if ip4 == nil {
		return nil, [4]byte{}, false
	}
	var addr [4]byte
	copy(addr[:], ip4)
	return ua, addr, true
}

// ReadBatch reads up to len(bufs) datagrams, blocking until at least one arrives.
func (c *batchUDPConn) ReadBatch(bufs [][]byte, sizes []int, froms []net.Addr) (int, error) {
	n := len(bufs)
	if len(sizes) < n {
		n = len(sizes)
	}
	if len(froms) < n {
		n = len(froms)
	}
	if n == 0 {
		return 0, nil
	}
	if !c.ipv4 {
		// IPv6 / unusual socket families keep the one-by-one path.
		k, addr, err := c.ReadFrom(bufs[0])
		if err != nil {
			return 0, err
		}
		sizes[0] = k
		froms[0] = addr
		return 1, nil
	}
	raw, err := c.SyscallConn()
	if err != nil {
		return 0, err
	}

	c.rxMu.Lock()
	defer c.rxMu.Unlock()
	if len(c.rxMsgs) < n {
		c.rxMsgs = make([]mmsghdr, n)
		c.rxIovs = make([]unix.Iovec, n)
		c.rxNames = make([]unix.RawSockaddrInet4, n)
	}
	msgs, iovs, names := c.rxMsgs[:n], c.rxIovs[:n], c.rxNames[:n]
	for i := 0; i < n; i++ {
		if len(bufs[i]) == 0 {
			return 0, errors.New("batch udp: empty receive buffer")
		}
		iovs[i].Base = &bufs[i][0]
		iovs[i].SetLen(len(bufs[i]))
		names[i] = unix.RawSockaddrInet4{}
		msgs[i] = mmsghdr{}
		msgs[i].Hdr.Name = (*byte)(unsafe.Pointer(&names[i]))
		msgs[i].Hdr.Namelen = uint32(unsafe.Sizeof(names[i]))
		msgs[i].Hdr.Iov = &iovs[i]
		msgs[i].Hdr.SetIovlen(1)
	}

	var got int
	var serr error
	err = raw.Read(func(fd uintptr) bool {
		r, _, e := unix.Syscall6(unix.SYS_RECVMMSG, fd,
			uintptr(unsafe.Pointer(&msgs[0])), uintptr(n), unix.MSG_DONTWAIT, 0, 0)
		if e == unix.EAGAIN {
			return false
		}
		if e != 0 {
			serr = e
			return true
		}
		got = int(r)
		return true
	})
	if err != nil {
		return 0, err
	}
	if serr != nil {
		return 0, serr
	}
	for i := 0; i < got; i++ {
		sizes[i] = int(msgs[i].Len)
		sa := names[i]
		ip := net.IPv4(sa.Addr[0], sa.Addr[1], sa.Addr[2], sa.Addr[3])
		pb := (*[2]byte)(unsafe.Pointer(&sa.Port))
		port := int(binary.BigEndian.Uint16(pb[:]))
		froms[i] = &net.UDPAddr{IP: ip, Port: port}
	}
	return got, nil
}

// buildCmsgUDPGSO builds a cmsghdr carrying UDP_SEGMENT(segSize).
func buildCmsgUDPGSO(dst []byte, segSize int) []byte {
	need := unix.CmsgSpace(2)
	if cap(dst) < need {
		dst = make([]byte, need)
	} else {
		dst = dst[:need]
		for i := range dst {
			dst[i] = 0
		}
	}
	h := (*unix.Cmsghdr)(unsafe.Pointer(&dst[0]))
	h.Level = unix.IPPROTO_UDP
	h.Type = udpSegmentCmsg
	h.Len = uint64(unix.CmsgLen(2))
	off := unix.CmsgLen(0)
	*(*uint16)(unsafe.Pointer(&dst[off])) = uint16(segSize)
	return dst
}

func (c *batchUDPConn) sendGSO(payload []byte, segSize int, dst *net.UDPAddr, addr4 [4]byte) error {
	raw, err := c.SyscallConn()
	if err != nil {
		return err
	}
	oob := buildCmsgUDPGSO(c.gsoOOB, segSize)
	c.gsoOOB = oob
	sa := &unix.SockaddrInet4{Port: dst.Port, Addr: addr4}
	var serr error
	err = raw.Write(func(fd uintptr) bool {
		_, serr = unix.SendmsgN(int(fd), payload, oob, sa, unix.MSG_DONTWAIT)
		if serr == unix.EAGAIN {
			return false
		}
		return true
	})
	if err != nil {
		return err
	}
	return serr
}

func (c *batchUDPConn) sendMMsg(bufs [][]byte, dst *net.UDPAddr, addr4 [4]byte) (int, error) {
	n := len(bufs)
	if n == 0 {
		return 0, nil
	}
	raw, err := c.SyscallConn()
	if err != nil {
		return 0, err
	}
	c.txMu.Lock()
	defer c.txMu.Unlock()
	if len(c.txMsgs) < n {
		c.txMsgs = make([]mmsghdr, n)
		c.txIovs = make([]unix.Iovec, n)
	}
	msgs, iovs := c.txMsgs[:n], c.txIovs[:n]
	c.txName = unix.RawSockaddrInet4{Family: unix.AF_INET, Port: htons(uint16(dst.Port)), Addr: addr4}
	for i, b := range bufs {
		if len(b) == 0 {
			return 0, errors.New("batch udp: empty write buffer")
		}
		iovs[i].Base = &b[0]
		iovs[i].SetLen(len(b))
		msgs[i] = mmsghdr{}
		msgs[i].Hdr.Name = (*byte)(unsafe.Pointer(&c.txName))
		msgs[i].Hdr.Namelen = uint32(unsafe.Sizeof(c.txName))
		msgs[i].Hdr.Iov = &iovs[i]
		msgs[i].Hdr.SetIovlen(1)
	}
	var got int
	var serr error
	err = raw.Write(func(fd uintptr) bool {
		r, _, e := unix.Syscall6(unix.SYS_SENDMMSG, fd,
			uintptr(unsafe.Pointer(&msgs[0])), uintptr(n), unix.MSG_DONTWAIT, 0, 0)
		if e == unix.EAGAIN {
			return false
		}
		if e != 0 {
			serr = e
			return true
		}
		got = int(r)
		return true
	})
	if err != nil {
		return 0, err
	}
	if serr != nil {
		return got, serr
	}
	return got, nil
}

// WriteBatch sends bufs to one peer. Runs of equal-sized frames are offered to
// UDP_SEGMENT (GSO) when the kernel supports it; every other batch uses
// sendmmsg. Any unsupported/partial path falls back cleanly to per-datagram
// writes, so correctness never depends on the offload.
func (c *batchUDPConn) WriteBatch(bufs [][]byte, to net.Addr) (int, error) {
	if len(bufs) == 0 {
		return 0, nil
	}
	dst, addr4, ok := udpAddrToV4(to)
	if !ok || !c.ipv4 {
		for i, b := range bufs {
			if _, err := c.WriteTo(b, to); err != nil {
				return i, err
			}
		}
		return len(bufs), nil
	}
	if len(bufs) == 1 {
		if _, err := c.WriteTo(bufs[0], to); err != nil {
			return 0, err
		}
		return 1, nil
	}

	c.gsoMu.Lock()
	defer c.gsoMu.Unlock()

	sentTotal := 0
	i := 0
	for i < len(bufs) {
		// Maximal equal-length run (GSO requires all segments but the last equal;
		// exact equal runs are the common case for full-MTU tunnel traffic).
		j := i + 1
		segSize := len(bufs[i])
		if !c.gsoDisabled.Load() && segSize > 0 {
			for j < len(bufs) && len(bufs[j]) == segSize && j-i < maxGSOSegments && (j-i+1)*segSize <= 65000 {
				j++
			}
		}
		if j-i >= 2 && !c.gsoDisabled.Load() {
			run := bufs[i:j]
			need := len(run) * segSize
			if cap(c.gsoData) < need {
				c.gsoData = make([]byte, need)
			} else {
				c.gsoData = c.gsoData[:need]
			}
			pos := 0
			for _, b := range run {
				copy(c.gsoData[pos:], b)
				pos += len(b)
			}
			err := c.sendGSO(c.gsoData, segSize, dst, addr4)
			if err == nil {
				sentTotal += len(run)
				i = j
				continue
			}
			if !isGSOUnsupported(err) {
				// Unexpected/send error: try per-frame writes for this run.
				for _, b := range run {
					if _, werr := c.WriteTo(b, to); werr != nil {
						return sentTotal, werr
					}
					sentTotal++
				}
				i = j
				continue
			}
			// Kernel/route refused segmentation: disable for this socket and fall
			// through to sendmmsg for this run.
			c.gsoDisabled.Store(true)
		}

		// Send the rest of this non-GSO run (or the whole remainder) with sendmmsg.
		end := j
		if end <= i {
			end = i + 1
		}
		for i < end {
			take := end - i
			if take > 64 {
				take = 64
			}
			got, err := c.sendMMsg(bufs[i:i+take], dst, addr4)
			sentTotal += got
			i += got
			if err != nil {
				// Fall back to RT-integrated per-datagram writes for the remainder.
				for ; i < end; i++ {
					if _, werr := c.WriteTo(bufs[i], to); werr != nil {
						return sentTotal, werr
					}
					sentTotal++
				}
				break
			}
			if got == 0 {
				for ; i < end; i++ {
					if _, werr := c.WriteTo(bufs[i], to); werr != nil {
						return sentTotal, werr
					}
					sentTotal++
				}
				break
			}
		}
	}
	if sentTotal != len(bufs) {
		return sentTotal, nil
	}
	return sentTotal, nil
}

func isGSOUnsupported(err error) bool {
	return errors.Is(err, unix.EINVAL) || errors.Is(err, unix.ENOPROTOOPT) ||
		errors.Is(err, unix.EOPNOTSUPP) || errors.Is(err, unix.EIO) ||
		errors.Is(err, unix.EMSGSIZE) || errors.Is(err, unix.ENOSYS)
}
