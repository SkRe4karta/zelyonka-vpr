//go:build windows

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

// Isolate the new meeting from the long-lived UDP side of the guest. Echo
// only synthetic process-local test frames, never real WireGuard traffic.
type meetingMirror struct {
	deliver     func([]byte)
	initialized chan struct{}
	once        sync.Once
}

func (m *meetingMirror) SetOnData(f func([]byte)) { m.deliver = f }
func (m *meetingMirror) SendData(data []byte) {
	b := bytes.Clone(data)
	switch b[0] {
	case msgPing:
		b[0] = msgPong
		m.deliver(b)
		m.once.Do(func() { close(m.initialized) })
	case msgToServer:
		b[0] = msgToClient
		m.deliver(b)
	}
}

func TestRejoinKeepsLocalWireGuardSocket(t *testing.T) {
	// manager.start owns a readiness listener and UDP worker for its lifetime.
	if os.Getenv("ZV_CONTINUITY_CHILD") != "yes" {
		ctx, cancel := context.WithTimeout(context.Background(), 12*time.Second)
		defer cancel()
		cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestRejoinKeepsLocalWireGuardSocket$", "-test.timeout=10s")
		cmd.Env = append(os.Environ(), "ZV_CONTINUITY_CHILD=yes")
		if result, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("guest continuity: %v %s", err, result)
		}
		return
	}
	wait := func(ch chan struct{}) {
		t.Helper()
		select {
		case <-ch:
		case <-time.After(2 * time.Second):
			t.Fatal("missing peer proof")
		}
	}
	socket := func() *net.UDPConn {
		conn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { conn.Close() })
		return conn
	}
	client, other, reserve := socket(), socket(), socket()
	endpoint := reserve.LocalAddr().(*net.UDPAddr)
	reserve.Close()
	var link guestLink
	first := &meetingMirror{initialized: make(chan struct{})}
	link.attach(first, false, nil)
	guest := &manager{port: endpoint.Port}
	guest.start(&link)
	wait(first.initialized)
	if !guest.proved.Load() {
		t.Fatal("initial guest not ready")
	}
	send := func(s *net.UDPConn, frame []byte) {
		t.Helper()
		if _, err := s.WriteToUDP(frame, endpoint); err != nil {
			t.Fatal(err)
		}
	}
	expect := func(frame []byte) {
		t.Helper()
		buf := make([]byte, 1500)
		if err := client.SetReadDeadline(time.Now().Add(2 * time.Second)); err != nil {
			t.Fatal(err)
		}
		n, addr, err := client.ReadFromUDP(buf)
		if err != nil || addr.Port != endpoint.Port || !addr.IP.IsLoopback() || !bytes.Equal(frame, buf[:n]) {
			t.Fatalf("lost local endpoint or wrong packet: %v", err)
		}
	}
	start := make([]byte, 148)
	start[0] = 1
	send(client, start)
	expect(start)
	for i := 1; i <= 3; i++ {
		if !link.detach() {
			t.Fatal("active generation expected")
		}
		next := &meetingMirror{initialized: make(chan struct{})}
		confirmed := make(chan struct{})
		link.attach(next, true, func() { close(confirmed) })
		wait(confirmed)
		// The new channel must not reset the already established local peer.
		send(other, start)
		frame := make([]byte, 1312)
		frame[0] = 4
		frame[4] = byte(i)
		send(client, frame)
		expect(frame)
	}
}
