package main

import (
	"bytes"
	"context"
	"net"
	"os"
	"os/exec"
	"sync"
	"testing"
	"time"
)

// Exercise both real UDP bridges without a provider, a VPN driver, or keys.
// Only the WebRTC link and the WireGuard endpoints are simulated.
type localLink struct {
	peer  *localLink
	data  func([]byte)
	once  sync.Once
	ready chan struct{}
}

func (l *localLink) SendData(b []byte) {
	l.peer.data(bytes.Clone(b))
	if b[0] == msgPong {
		l.once.Do(func() { close(l.ready) })
	}
}
func (l *localLink) SetOnData(f func([]byte)) { l.data = f }
func (*localLink) SetOnClose(func())          {}
func (*localLink) Reconfigure(int, int)       {}

func TestGuestPair(t *testing.T) {
	// The production workers have process lifetime. Run them in a dedicated
	// test process so all sockets and readiness goroutines end with this test.
	if os.Getenv("ZV_PAIR_TEST_CHILD") != "1" {
		ctx, cancel := context.WithTimeout(context.Background(), 12*time.Second)
		defer cancel()
		cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestGuestPair$", "-test.timeout=10s")
		cmd.Env = append(os.Environ(), "ZV_PAIR_TEST_CHILD=1")
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("loopback pair: %v %s", err, out)
		}
		return
	}
	local := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)}
	socket := func() *net.UDPConn {
		conn, err := net.ListenUDP("udp4", local)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { conn.Close() })
		return conn
	}
	addr := func(s *net.UDPConn) *net.UDPAddr { return s.LocalAddr().(*net.UDPAddr) }
	wire, client, other, reserve := socket(), socket(), socket(), socket()
	dst := addr(reserve)
	reserve.Close()
	uplink := &localLink{}
	downlink := &localLink{peer: uplink, ready: make(chan struct{})}
	uplink.peer = downlink
	(&manager{server: true, port: addr(wire).Port}).start(downlink)
	(&manager{port: dst.Port}).start(uplink)
	select {
	case <-downlink.ready:
	case <-time.After(2 * time.Second):
		t.Fatal("no round trip")
	}
	send := func(s *net.UDPConn, target *net.UDPAddr, b []byte) {
		if n, err := s.WriteToUDP(b, target); err != nil || n != len(b) {
			t.Fatalf("send: %v (%d bytes)", err, n)
		}
	}
	receive := func(s *net.UDPConn, b []byte) *net.UDPAddr {
		buf := make([]byte, 2048)
		if err := s.SetReadDeadline(time.Now().Add(2 * time.Second)); err != nil {
			t.Fatal(err)
		}
		n, from, err := s.ReadFromUDP(buf)
		if err != nil || !bytes.Equal(b, buf[:n]) || !from.IP.IsLoopback() {
			t.Fatalf("expected %d, received %d bytes: %v", len(b), n, err)
		}
		return from
	}
	message := func(kind byte, size int) []byte {
		b := make([]byte, size)
		b[0] = kind
		for i := 4; i < size; i++ {
			b[i] = byte(i)
		}
		return b
	}
	// A data packet cannot claim the client port. Once a valid initiation
	// fixes that port, a second local sender must not take it over.
	send(other, dst, message(4, 32))
	init := message(1, 148)
	send(client, dst, init)
	service := receive(wire, init)
	reply := message(2, 92)
	send(wire, service, reply)
	if receive(client, reply).Port != dst.Port {
		t.Fatal("wrong client endpoint")
	}
	send(other, dst, init)
	send(client, dst, message(4, 1313))
	send(client, dst, message(5, 64))
	full := message(4, 1312)
	send(client, dst, full)
	if receive(wire, full).Port != service.Port {
		t.Fatal("server port changed")
	}
	send(wire, service, message(4, 1313))
	send(wire, service, full)
	receive(client, full)
}
