package joiner

import (
	"crypto/tls"
	"errors"
	"net"
	"net/http"
	"os"
	"syscall"
	"testing"

	"github.com/gorilla/websocket"
)

func TestHandshakeFailureStopsOnRefusalOrCertificateError(t *testing.T) {
	if handshakeFailure(nil, &tls.CertificateVerificationError{Err: errors.New("private")}) != "certificate error" {
		t.Fatal("certificate failure")
	}
	for _, code := range []int{401, 403, 404} {
		if handshakeFailure(&http.Response{StatusCode: code}, errors.New("private")) != "status 403" {
			t.Fatal("access failure")
		}
	}
	if handshakeFailure(nil, errors.New("private")) != "ws connect failed" {
		t.Fatal("transport failure")
	}
}

func TestCloseMessagesNeverIncludeCloseReasonOrAddresses(t *testing.T) {
	for _, tc := range []struct {
		err  error
		want string
	}{
		{&websocket.CloseError{Code: 1000, Text: "secret"}, "guest control remote closed"},
		{&websocket.CloseError{Code: 1008, Text: "secret"}, "guest admission refused"},
		{&websocket.CloseError{Code: 1006, Text: "secret"}, "guest control unexpected eof"},
		{&websocket.CloseError{Code: 4000, Text: "secret"}, "guest control remote error"},
		{&net.OpError{Op: "read", Addr: &net.TCPAddr{IP: net.IPv4(192, 0, 2, 1)}, Err: syscall.ECONNRESET}, "guest control reset"},
		{os.ErrDeadlineExceeded, "guest control timeout"},
		{errors.New("secret"), "guest control read failed"},
	} {
		if controlEnd(tc.err) != tc.want {
			t.Fatal("unexpected close classification")
		}
	}
}
