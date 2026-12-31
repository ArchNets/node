package transport

import (
	"net"
	"testing"
	"time"
)

func freeUDPAddr(t *testing.T) string {
	t.Helper()
	c, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	addr := c.LocalAddr().String()
	_ = c.Close()
	return addr
}

func TestKCPGamingProfileSettings(t *testing.T) {
	s := KCPSettingsForProfile("gaming", true)
	if s.MTU != 1350 || s.Interval != 10 || s.Resend != 2 || s.NoDelay != 1 || s.NoCongestion != 1 {
		t.Fatalf("unexpected gaming KCP profile: %+v", s)
	}
	if s.SndWnd != 4096 || s.RcvWnd != 4096 {
		t.Fatalf("expected 4096 windows, got %d/%d", s.SndWnd, s.RcvWnd)
	}
	if s.DataShards != 0 || s.ParityShards != 0 {
		t.Fatalf("expected FEC off by default for gaming profile, got %d+%d", s.DataShards, s.ParityShards)
	}
	sm := SmuxConfigForProfile("gaming")
	if sm.MaxStreamBuffer != 8*1024*1024 || sm.MaxReceiveBuffer != 16*1024*1024 || sm.MaxFrameSize != 65535 || sm.KeepAliveTimeout != 8*time.Second {
		t.Fatalf("unexpected gaming smux config: %+v", sm)
	}
}

func TestKCPDatagramChannelRoundTrip(t *testing.T) {
	for _, tc := range []struct {
		name         string
		dataShards   int
		parityShards int
	}{
		{name: "fec-off", dataShards: 0, parityShards: 0},
		{name: "fec-10-2", dataShards: 10, parityShards: 2},
	} {
		t.Run(tc.name, func(t *testing.T) {
			addr := freeUDPAddr(t)
			ln, side, err := ListenKCPDatagramCarrier(addr, "test-secret-123", KCPSettings{MTU: 1350, Interval: 10, Resend: 2, NoDelay: 1, NoCongestion: 1, SndWnd: 4096, RcvWnd: 4096})
			if err != nil {
				t.Fatal(err)
			}
			defer ln.Close()
			entryCh, err := NewKCPDatagramChannel(side, "test-secret-123", true, nil, tc.dataShards, tc.parityShards)
			if err != nil {
				t.Fatal(err)
			}
			defer entryCh.Close()

			dialSide, remoteAddr, err := DialKCPDatagramSide(addr)
			if err != nil {
				t.Fatal(err)
			}
			exitCh, err := NewKCPDatagramChannel(dialSide, "test-secret-123", false, remoteAddr, tc.dataShards, tc.parityShards)
			if err != nil {
				t.Fatal(err)
			}
			defer exitCh.Close()

			if err := exitCh.SendRegister(remoteAddr); err != nil {
				t.Fatal(err)
			}

			readWithTimeout := func(ch *KCPDatagramChannel) (KCPDatagramFrame, net.Addr, error) {
				type res struct {
					f   KCPDatagramFrame
					a   net.Addr
					err error
				}
				chRes := make(chan res, 1)
				go func() {
					f, a, e := ch.ReadFrame()
					chRes <- res{f, a, e}
				}()
				select {
				case r := <-chRes:
					return r.f, r.a, r.err
				case <-time.After(3 * time.Second):
					return KCPDatagramFrame{}, nil, contextDeadlineExceeded{}
				}
			}

			var regFrame KCPDatagramFrame
			regFrame, peerAddr, err := readWithTimeout(entryCh)
			if err != nil {
				t.Fatalf("read register: %v", err)
			}
			if regFrame.Type != KCPDatagramTypeRegister {
				t.Fatalf("expected register frame, got %d", regFrame.Type)
			}

			payload := []byte("hello-kcp-datagram-fast-path")
			if err := entryCh.SendData(0x1122334455667788, 5301, payload, peerAddr, 1); err != nil {
				t.Fatal(err)
			}
			got, _, err := readWithTimeout(exitCh)
			if err != nil {
				t.Fatalf("read data: %v", err)
			}
			if got.FlowID != 0x1122334455667788 || got.TargetPort != 5301 || string(got.Payload) != string(payload) {
				t.Fatalf("bad data frame: %+v payload=%q", got, got.Payload)
			}

			reply := []byte("hello-reply")
			if err := exitCh.SendData(got.FlowID, got.TargetPort, reply, nil, 2); err != nil {
				t.Fatal(err)
			}
			back, _, err := readWithTimeout(entryCh)
			if err != nil {
				t.Fatalf("read reply: %v", err)
			}
			if string(back.Payload) != string(reply) {
				t.Fatalf("bad reply payload: %q", back.Payload)
			}
		})
	}
}

type contextDeadlineExceeded struct{}

func (contextDeadlineExceeded) Error() string { return "timeout waiting for kcp datagram frame" }
