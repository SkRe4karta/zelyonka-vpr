//go:build windows

package main

import (
	"bytes"
	"sync/atomic"
	"testing"
	"time"
)

type memoryMedia struct {
	sent     chan []byte
	callback func([]byte)
}

func (m *memoryMedia) SetOnData(fn func([]byte)) { m.callback = fn }
func (m *memoryMedia) SendData(b []byte)         { m.sent <- bytes.Clone(b) }

func TestNoForwardUntilFreshGuestProof(t *testing.T) {
	var l guestLink
	old := &memoryMedia{sent: make(chan []byte, 4)}
	l.attach(old, false, nil)
	var received, confirmed atomic.Int32
	l.SetOnData(func([]byte) { received.Add(1) })
	old.callback([]byte{msgToClient})
	if received.Load() != 1 || !l.detach() {
		t.Fatal("initial link failed")
	}
	l.SendData([]byte{msgToServer})
	if len(old.sent) != 0 {
		t.Fatal("data left while detached")
	}
	fresh := &memoryMedia{sent: make(chan []byte, 16)}
	l.attach(fresh, true, func() { confirmed.Add(1) })
	defer l.detach()
	var probe []byte
	select {
	case probe = <-fresh.sent:
	case <-time.After(time.Second):
		t.Fatal("replacement probe absent")
	}
	if len(probe) != probeLen || probe[0] != msgPing {
		t.Fatal("unexpected data before proof")
	}
	probe[0] = msgPong
	forged := bytes.Clone(probe)
	forged[3] ^= 1
	old.callback(probe)
	fresh.callback(forged)
	old.callback([]byte{msgToClient})
	fresh.callback([]byte{msgToClient})
	l.SendData([]byte{msgToServer})
	if received.Load() != 1 || confirmed.Load() != 0 || len(fresh.sent) != 0 {
		t.Fatal("unproved link accepted")
	}
	fresh.callback(probe)
	old.callback([]byte{msgToClient})
	fresh.callback([]byte{msgToClient})
	if received.Load() != 2 || confirmed.Load() != 1 {
		t.Fatal("new link did not isolate old frames")
	}
	l.SendData([]byte{msgToServer})
	if b := <-fresh.sent; len(b) != 1 || b[0] != msgToServer {
		t.Fatal("missing data after fresh proof")
	}
	if !l.detach() || l.detach() {
		t.Fatal("detach is not idempotent")
	}
}

func TestGuestRetryGrant(t *testing.T) {
	for _, grant := range [][]byte{nil, {'R'}, {'S', 1}, {'R', 0}, {'R', 11}, {'R', 255}} {
		if readGrant(bytes.NewReader(grant)) != 0 {
			t.Fatal("unexpected retry grant")
		}
	}
	if readGrant(bytes.NewReader([]byte{'R', 3})) != 3 {
		t.Fatal("missing retry grant")
	}
	for _, msg := range []string{"guest certificate error", "guest admission refused", "guest control remote closed", "guest control remote error", "guest control newer error", ""} {
		if transientControl(msg) {
			t.Fatal("unapproved retry")
		}
	}
	if !transientControl("guest control reset") {
		t.Fatal("network failure not handled")
	}
}
