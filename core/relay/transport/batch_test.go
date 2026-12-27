//go:build linux

package transport

import (
	"bytes"
	"fmt"
	"net"
	"testing"
	"time"
)

func listenBatchUDP(t *testing.T) (*batchUDPConn, *batchUDPConn) {
	t.Helper()
	srvUDP, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	cliUDP, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 0})
	if err != nil {
		srvUDP.Close()
		t.Fatal(err)
	}
	t.Cleanup(func() { srvUDP.Close(); cliUDP.Close() })
	return newBatchUDPConn(srvUDP), newBatchUDPConn(cliUDP)
}

func TestBatchUDPReadWriteGSO(t *testing.T) {
	srv, cli := listenBatchUDP(t)
	_ = cli.SetDeadline(time.Now().Add(3 * time.Second))
	_ = srv.SetDeadline(time.Now().Add(3 * time.Second))

	const count = 8
	const size = 1200
	payloads := make([][]byte, count)
	for i := range payloads {
		payloads[i] = bytes.Repeat([]byte{byte('A' + i)}, size)
	}
	if n, err := cli.WriteBatch(payloads, srv.LocalAddr()); err != nil || n != count {
		t.Fatalf("WriteBatch equal: n=%d err=%v", n, err)
	}
	bufs := make([][]byte, 32)
	for i := range bufs {
		bufs[i] = make([]byte, 2048)
	}
	sizes := make([]int, 32)
	froms := make([]net.Addr, 32)
	got := 0
	seen := make(map[byte]bool)
	for got < count {
		n, err := srv.ReadBatch(bufs, sizes, froms)
		if err != nil {
			t.Fatal(err)
		}
		for i := 0; i < n; i++ {
			if sizes[i] != size {
				t.Fatalf("size=%d want %d", sizes[i], size)
			}
			seen[bufs[i][0]] = true
			got++
		}
	}
	for i := range payloads {
		if !seen[byte('A'+i)] {
			t.Fatalf("missing payload %d", i)
		}
	}

	// Mixed sizes contain a trailing short frame; exercise the sendmmsg path.
	mixed := [][]byte{
		bytes.Repeat([]byte("x"), 1000),
		bytes.Repeat([]byte("y"), 1000),
		bytes.Repeat([]byte("z"), 37),
	}
	if n, err := cli.WriteBatch(mixed, srv.LocalAddr()); err != nil || n != len(mixed) {
		t.Fatalf("WriteBatch mixed: n=%d err=%v", n, err)
	}
	got = 0
	for got < len(mixed) {
		n, err := srv.ReadBatch(bufs[:len(mixed)], sizes[:len(mixed)], froms[:len(mixed)])
		if err != nil {
			t.Fatal(err)
		}
		got += n
	}
}

func TestOpenBaseUDPEmptyHostUsesIPv4Batch(t *testing.T) {
	srvPc, err := openBaseUDPPacketConn("", 0, true)
	if err != nil {
		t.Fatal(err)
	}
	defer srvPc.Close()
	cliPc, err := openBaseUDPPacketConn("", 0, false)
	if err != nil {
		t.Fatal(err)
	}
	defer cliPc.Close()
	srv, ok := srvPc.(*batchUDPConn)
	if !ok {
		t.Fatalf("server carrier is %T, want *batchUDPConn", srvPc)
	}
	cli, ok := cliPc.(*batchUDPConn)
	if !ok {
		t.Fatalf("client carrier is %T, want *batchUDPConn", cliPc)
	}
	if !srv.ipv4 || !cli.ipv4 {
		t.Fatalf("expected IPv4 batch sockets: srv=%v cli=%v local=%v/%v", srv.ipv4, cli.ipv4, srv.LocalAddr(), cli.LocalAddr())
	}
	_ = srv.SetDeadline(time.Now().Add(2 * time.Second))
	_ = cli.SetDeadline(time.Now().Add(2 * time.Second))
	want := [][]byte{bytes.Repeat([]byte("a"), 100), bytes.Repeat([]byte("b"), 100)}
	if n, err := cli.WriteBatch(want, srv.LocalAddr()); err != nil || n != 2 {
		t.Fatalf("WriteBatch: n=%d err=%v", n, err)
	}
	bufs := [][]byte{make([]byte, 512), make([]byte, 512)}
	sizes := make([]int, 2)
	froms := make([]net.Addr, 2)
	got := 0
	for got < 2 {
		n, err := srv.ReadBatch(bufs, sizes, froms)
		if err != nil {
			t.Fatal(err)
		}
		got += n
	}
	if froms[0] == nil || froms[0].(*net.UDPAddr).Port != cli.LocalAddr().(*net.UDPAddr).Port {
		t.Fatalf("bad source addr %v want port %d", froms[0], cli.LocalAddr().(*net.UDPAddr).Port)
	}
}

func TestDirectTUNUDPWrapperBatches(t *testing.T) {
	type wrapperFactory func(pc net.PacketConn, isServer bool) net.PacketConn
	wrappers := []struct {
		name string
		mk   wrapperFactory
	}{
		{"dtls", func(pc net.PacketConn, s bool) net.PacketConn { return NewDTLS13PacketConn(pc, s) }},
		{"quicv1", func(pc net.PacketConn, s bool) net.PacketConn { return NewQUICv1PacketConn(pc, "pw", s) }},
		{"srtp", func(pc net.PacketConn, s bool) net.PacketConn { return NewSRTPPacketConn(pc, "pw", s) }},
		{"wgstealth", func(pc net.PacketConn, s bool) net.PacketConn { return NewWGStealthPacketConn(pc, "pw", s) }},
		{"dnscrypt", func(pc net.PacketConn, s bool) net.PacketConn { return NewDNSCryptPacketConn(pc, "pw", s) }},
		{"ntp", func(pc net.PacketConn, s bool) net.PacketConn { return NewNTPPacketConn(pc, "pw", s) }},
		{"openvpndco", func(pc net.PacketConn, s bool) net.PacketConn { return NewOpenVPNDCOPacketConn(pc, "pw", s) }},
		{"enet", func(pc net.PacketConn, s bool) net.PacketConn { return NewENetPacketConn(pc, "pw", s) }},
	}
	for _, tc := range wrappers {
		t.Run(tc.name, func(t *testing.T) {
			srvBase, cliBase := listenBatchUDP(t)
			_ = srvBase.SetDeadline(time.Now().Add(2 * time.Second))
			_ = cliBase.SetDeadline(time.Now().Add(2 * time.Second))
			srv := tc.mk(srvBase, true)
			cli := tc.mk(cliBase, false)
			srvB, ok1 := srv.(PacketBatchConn)
			cliB, ok2 := cli.(PacketBatchConn)
			if !ok1 || !ok2 {
				t.Fatalf("wrapper does not implement PacketBatchConn: srv=%v cli=%v", ok1, ok2)
			}
			want := [][]byte{
				bytes.Repeat([]byte("a"), 900),
				bytes.Repeat([]byte("b"), 900),
				bytes.Repeat([]byte("c"), 900),
			}
			if n, err := cliB.WriteBatch(want, srv.LocalAddr()); err != nil || n != len(want) {
				t.Fatalf("WriteBatch: n=%d err=%v", n, err)
			}
			bufs := [][]byte{make([]byte, 2048), make([]byte, 2048), make([]byte, 2048)}
			sizes := make([]int, 3)
			froms := make([]net.Addr, 3)
			got := 0
			seen := map[byte]bool{}
			for got < len(want) {
				n, err := srvB.ReadBatch(bufs, sizes, froms)
				if err != nil {
					t.Fatal(err)
				}
				for i := 0; i < n; i++ {
					if sizes[i] != 900 {
						t.Fatalf("size=%d want 900", sizes[i])
					}
					seen[bufs[i][0]] = true
					got++
				}
			}
			for _, p := range want {
				if !seen[p[0]] {
					t.Fatalf("missing payload %q", p[0])
				}
			}
		})
	}
}

func TestCreativeProfilesBatchRoundTrip(t *testing.T) {
	for _, tc := range []struct {
		name string
		mk   func(net.PacketConn, bool) net.PacketConn
	}{
		{"l3-turn", func(pc net.PacketConn, s bool) net.PacketConn { return NewTURNPacketConn(pc, s) }},
		{"l3-rustdesk", func(pc net.PacketConn, s bool) net.PacketConn { return NewRustDeskPacketConn(pc, "pw", s) }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			srvBase, cliBase := listenBatchUDP(t)
			_ = srvBase.SetDeadline(time.Now().Add(2 * time.Second))
			_ = cliBase.SetDeadline(time.Now().Add(2 * time.Second))
			srv := tc.mk(srvBase, true)
			cli := tc.mk(cliBase, false)
			srvB, ok1 := srv.(PacketBatchConn)
			cliB, ok2 := cli.(PacketBatchConn)
			if !ok1 || !ok2 {
				t.Fatalf("missing PacketBatchConn: srv=%v cli=%v", ok1, ok2)
			}
			want := [][]byte{bytes.Repeat([]byte("u"), 700), bytes.Repeat([]byte("v"), 85), bytes.Repeat([]byte("w"), 9)}
			if n, err := cliB.WriteBatch(want, srv.LocalAddr()); err != nil || n != len(want) {
				t.Fatalf("WriteBatch: n=%d err=%v", n, err)
			}
			bufs := [][]byte{make([]byte, 2048), make([]byte, 2048), make([]byte, 2048)}
			sizes := make([]int, 3)
			froms := make([]net.Addr, 3)
			got := 0
			seen := map[byte]bool{}
			for got < 3 {
				n, err := srvB.ReadBatch(bufs, sizes, froms)
				if err != nil {
					t.Fatal(err)
				}
				for i := 0; i < n; i++ {
					if sizes[i] != 700 && sizes[i] != 85 && sizes[i] != 9 {
						t.Fatalf("size=%d", sizes[i])
					}
					seen[bufs[i][0]] = true
					got++
				}
			}
			if !seen['u'] || !seen['v'] || !seen['w'] {
				t.Fatalf("missing payloads: %v", seen)
			}
		})
	}
}

func TestMultiUDPCarrierBatch(t *testing.T) {
	var entry, exit net.PacketConn
	var base int
	for cand := 42000; cand < 45000; cand += 4 {
		e, err := OpenMultiL3UDPCarrier("127.0.0.1", cand, 4, true)
		if err == nil {
			entry = e
			base = cand
			break
		}
	}
	if entry == nil {
		t.Fatal("no free 4-port range")
	}
	defer entry.Close()
	var err error
	exit, err = OpenMultiL3UDPCarrier("127.0.0.1", base, 4, false)
	if err != nil {
		t.Fatal(err)
	}
	defer exit.Close()
	eb := entry.(*multiUDPConn)
	exitB := exit.(PacketBatchConn)
	entryB := entry.(PacketBatchConn)
	_ = entry.SetDeadline(time.Now().Add(3 * time.Second))
	_ = exit.SetDeadline(time.Now().Add(3 * time.Second))
	// keepalive broadcast lets entry learn all exit peer ports
	if _, err := exit.WriteTo([]byte{0}, entry.LocalAddr()); err != nil {
		t.Fatal(err)
	}
	bufs := make([][]byte, 16)
	for i := range bufs {
		bufs[i] = make([]byte, 2048)
	}
	sizes := make([]int, 16)
	froms := make([]net.Addr, 16)
	got, err := eb.ReadBatch(bufs, sizes, froms)
	if err != nil || got < 1 {
		t.Fatalf("keepalive: got=%d err=%v", got, err)
	}
	for i := 0; i < got; i++ {
		if sizes[i] != 1 {
			t.Fatalf("keepalive size=%d", sizes[i])
		}
	}
	// all four entry->exit peer ports must now be learned
	for i := 0; i < 4; i++ {
		if eb.peers[i] == nil {
			t.Fatalf("peer %d not learned", i)
		}
	}
	want := make([][]byte, 12)
	for i := range want {
		want[i] = bytes.Repeat([]byte{byte('a' + i)}, 600)
	}
	if n, err := exitB.WriteBatch(want, entry.LocalAddr()); err != nil || n != len(want) {
		t.Fatalf("exit WriteBatch: n=%d err=%v", n, err)
	}
	seen := map[byte]bool{}
	total := 0
	for total < len(want) {
		n, err := eb.ReadBatch(bufs, sizes, froms)
		if err != nil {
			t.Fatal(err)
		}
		for i := 0; i < n; i++ {
			if sizes[i] == 1 && bufs[i][0] == 0 {
				continue
			}
			seen[bufs[i][0]] = true
			total++
		}
	}
	if len(seen) != len(want) {
		t.Fatalf("entry got %d/%d distinct", len(seen), len(want))
	}
	// entry->exit using learned peers
	if n, err := entryB.WriteBatch(want[:8], entry.LocalAddr()); err != nil || n != 8 {
		t.Fatalf("entry WriteBatch: n=%d err=%v", n, err)
	}
	ebufs := make([][]byte, 8)
	for i := range ebufs {
		ebufs[i] = make([]byte, 2048)
	}
	esizes := make([]int, 8)
	efroms := make([]net.Addr, 8)
	total = 0
	for total < 8 {
		n, err := exit.(*multiUDPConn).ReadBatch(ebufs, esizes, efroms)
		if err != nil {
			t.Fatal(err)
		}
		total += n
	}
}

func TestMultiFECCarrierBatch(t *testing.T) {
	var entryRaw net.PacketConn
	var base int
	for cand := 43000; cand < 46000; cand += 4 {
		e, err := OpenMultiL3UDPCarrier("127.0.0.1", cand, 4, true)
		if err == nil {
			entryRaw = e
			base = cand
			break
		}
	}
	if entryRaw == nil {
		t.Fatal("no free port range")
	}
	exitRaw, err := OpenMultiL3UDPCarrier("127.0.0.1", base, 4, false)
	if err != nil {
		t.Fatal(err)
	}
	entryPc, err := NewMultiFECPacketConn(entryRaw, 10, 2, "pw")
	if err != nil {
		t.Fatal(err)
	}
	defer entryPc.Close()
	exitPc, err := NewMultiFECPacketConn(exitRaw, 10, 2, "pw")
	if err != nil {
		t.Fatal(err)
	}
	defer exitPc.Close()
	entryB := entryPc.(PacketBatchConn)
	exitB := exitPc.(PacketBatchConn)
	_ = entryPc.SetDeadline(time.Now().Add(3 * time.Second))
	_ = exitPc.SetDeadline(time.Now().Add(3 * time.Second))
	if _, err := exitPc.WriteTo([]byte{0}, entryPc.LocalAddr()); err != nil {
		t.Fatal(err)
	}
	bufs := make([][]byte, 32)
	for i := range bufs {
		bufs[i] = make([]byte, 4096)
	}
	sizes := make([]int, 32)
	froms := make([]net.Addr, 32)
	ka := 0
	for ka < 4 {
		got, err := entryB.ReadBatch(bufs, sizes, froms)
		if err != nil {
			t.Fatalf("ka err=%v", err)
		}
		ka += got
	}
	want := make([][]byte, 15)
	for i := range want {
		want[i] = bytes.Repeat([]byte{byte('A' + i)}, 500+i)
	}
	if n, err := exitB.WriteBatch(want, entryPc.LocalAddr()); err != nil || n != len(want) {
		t.Fatalf("wb: n=%d err=%v", n, err)
	}
	seen := map[byte]bool{}
	total := 0
	for total < len(want) {
		n, err := entryB.ReadBatch(bufs, sizes, froms)
		if err != nil {
			t.Fatal(err)
		}
		for i := 0; i < n; i++ {
			seen[bufs[i][0]] = true
			total++
		}
	}
	if len(seen) != len(want) {
		t.Fatalf("got %d/%d", len(seen), len(want))
	}
}

func TestFECPacketConnBatchRoundTrip(t *testing.T) {
	srv, cli := listenBatchUDP(t)
	_ = cli.SetDeadline(time.Now().Add(3 * time.Second))
	_ = srv.SetDeadline(time.Now().Add(3 * time.Second))
	srvFecPc, err := NewFECPacketConnWithSecret(srv, 10, 2, "batch-secret")
	if err != nil {
		t.Fatal(err)
	}
	cliFecPc, err := NewFECPacketConnWithSecret(cli, 10, 2, "batch-secret")
	if err != nil {
		t.Fatal(err)
	}
	srvFec := srvFecPc.(*FECPacketConn)
	cliFec := cliFecPc.(*FECPacketConn)

	const total = 25
	want := make(map[string]bool)
	var batch [][]byte
	for i := 0; i < total; i++ {
		p := []byte(fmt.Sprintf("packet-%03d-%s", i, bytes.Repeat([]byte("q"), 800)))
		want[string(p)] = true
		batch = append(batch, p)
	}
	for start := 0; start < len(batch); start += 10 {
		end := start + 10
		if end > len(batch) {
			end = len(batch)
		}
		if n, err := cliFec.WriteBatch(batch[start:end], srvFec.LocalAddr()); err != nil || n != end-start {
			t.Fatalf("fec WriteBatch: n=%d err=%v", n, err)
		}
	}
	bufs := make([][]byte, 32)
	for i := range bufs {
		bufs[i] = make([]byte, 4096)
	}
	sizes := make([]int, 32)
	froms := make([]net.Addr, 32)
	got := 0
	deadline := time.Now().Add(3 * time.Second)
	for got < total && time.Now().Before(deadline) {
		n, err := srvFec.ReadBatch(bufs, sizes, froms)
		if err != nil {
			t.Fatal(err)
		}
		for i := 0; i < n; i++ {
			k := string(bufs[i][:sizes[i]])
			if !want[k] {
				t.Fatalf("unexpected payload len=%d head=%q", len(k), k[:min(16, len(k))])
			}
			delete(want, k)
			got++
		}
	}
	if got != total || len(want) != 0 {
		t.Fatalf("got %d/%d packets, missing=%d", got, total, len(want))
	}
}
