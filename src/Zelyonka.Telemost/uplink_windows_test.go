//go:build windows

package main

import (
	"context"
	"net"
	"slices"
	"testing"
)

type stubServerConn struct{ net.Conn }

func (*stubServerConn) RemoteAddr() net.Addr {
	return &net.TCPAddr{IP: net.IPv4(203, 0, 113, 42), Port: 443}
}

func TestBoundGuestAPIPeer(t *testing.T) {
	var calls []string
	const peer = "203.0.113.42:443"
	c := conferenceTCP{dial: func(ctx context.Context, network, addr string) (net.Conn, error) {
		if network != "tcp4" {
			t.Fatal("non-IPv4 socket")
		}
		calls = append(calls, addr)
		if len(calls) == 3 && addr == peer {
			return nil, errControlAddress
		}
		return &stubServerConn{}, nil
	}}
	for _, addr := range []string{conferenceAPI, conferenceAPI, conferenceAPI, "media.yandex.net:443"} {
		if _, err := c.open(context.Background(), "tcp", addr); err != nil {
			t.Fatal(err)
		}
	}
	for _, addr := range []string{"127.0.0.1:443", "example.org:443", "x.yandex.ru.example.org:443", "cloud-api.yandex.ru:0", "cloud-api.yandex.ru:71234", "cloud-api.yandex.ru"} {
		if _, err := c.open(context.Background(), "tcp", addr); err == nil {
			t.Fatal("unexpected destination")
		}
	}
	if !slices.Equal(calls, []string{conferenceAPI, peer, peer, conferenceAPI, "media.yandex.net:443"}) {
		t.Fatal("incorrect API scope")
	}
	if bindControl(4)("tcp6", "", nil) == nil || bindControl(0)("tcp4", "", nil) == nil {
		t.Fatal("invalid interface accepted")
	}
}
