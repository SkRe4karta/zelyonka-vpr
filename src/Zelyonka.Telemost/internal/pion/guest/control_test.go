package joiner

import (
	"errors"
	"net"
	"os"
	"syscall"
	"testing"

	"github.com/gorilla/websocket"
)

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
