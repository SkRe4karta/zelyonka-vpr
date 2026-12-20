package main

import (
	"fmt"
	"strings"
	"testing"
	"time"
)

func TestConfig(t *testing.T) {
	raw := fmt.Sprintf(`{"protocol":"zv-guest-wg-1","auth":{"provider":"telemost"},"room":{"id":"example"},"mode":"srv","crypto":{"key":"%s"},"wire":{"port":51820},"video":{"fps":30,"batch":8}}`, strings.Repeat("12", 32))
	if c, k, e := parse([]byte(raw), true); e != nil || len(k) != 32 || c.Crypto.Key != "" || c.Wire.Port != 51820 {
		t.Error("valid server config rejected")
	}
	if _, _, e := parse([]byte(raw), false); e == nil {
		t.Error("server config opened as client")
	}
	if _, _, e := parse([]byte(strings.Replace(raw, "srv", "cnc", 1)), false); e != nil {
		t.Error("client config rejected")
	}
	for _, m := range [][2]string{{"example", "foo/bar"}, {"51820", "65536"}, {"51820", "53"}, {"30,", "99,"}, {"telemost", "jitsi"}, {strings.Repeat("12", 32), strings.Repeat("00", 32)}, {"srv", "cnc"}, {"51820", `51820,"address":"127.0.0.1"`}, {"-wg-1", "-wg-2"}} {
		if _, _, e := parse([]byte(strings.Replace(raw, m[0], m[1], 1)), true); e == nil {
			t.Error("invalid configuration accepted")
		}
	}
	if _, _, e := parse([]byte(raw+"{}"), true); e == nil {
		t.Error("trailing data accepted")
	}
}
func TestPipePath(t *testing.T) {
	ok := `\\.\pipe\zv-room-` + strings.Repeat("3", 32)
	if !pipePattern.MatchString(ok) {
		t.Fatal("pipe rejected")
	}
	for _, bad := range []string{"config.json", ok + "/a", ok[:len(ok)-1], `\\example\pipe\zv-room-` + strings.Repeat("a", 32)} {
		if pipePattern.MatchString(bad) {
			t.Error("bad input path accepted")
		}
	}
}
func TestPeerLiveness(t *testing.T) {
	var c challenge
	start := time.Now()
	msg := c.issue(start)
	if c.accept(msg, start) {
		t.Fatal("reflected challenge")
	}
	msg[0] = msgPong
	if c.accept(msg[:512], start) {
		t.Fatal("partial reply")
	}
	if !c.accept(msg, start.Add(time.Second)) || c.accept(msg, start.Add(2*time.Second)) {
		t.Error("expected a single reply")
	}
	if c.expired(start.Add(8*time.Second)) || !c.expired(start.Add(25*time.Second)) {
		t.Error("peer timeout")
	}
	msg = c.issue(start)
	msg[0] = msgPong
	if c.accept(msg, start.Add(15*time.Second)) {
		t.Fatal("stale reply")
	}
	for i := range 400 {
		c.issue(start.Add(time.Duration(i) * time.Second))
	}
	if len(c.pending) > 7 {
		t.Error("unbounded pending probes")
	}
}
func TestDatagramSize(t *testing.T) {
	for _, test := range []struct {
		kind   byte
		size   int
		accept bool
	}{
		{1, 148, true}, {2, 92, true}, {3, 64, true}, {4, 32, true}, {4, 1312, true}, {1, 147, false}, {4, 1313, false}, {1, 31, false}, {5, 44, false},
	} {
		b := make([]byte, test.size)
		b[0] = test.kind
		if validWG(b) != test.accept {
			t.Errorf("kind %d size %d", test.kind, test.size)
		}
		b[1] = 7
		if validWG(b) {
			t.Error("unsupported reserved bits")
		}
	}
	if validWG(nil) {
		t.Error("empty datagram")
	}
}
