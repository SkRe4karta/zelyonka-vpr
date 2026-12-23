// Isolated HTTPS responder for --transport-matrix. Build in the pinned
// Xray-AWG module. All OS listeners are restricted to IPv4 loopback.
// WireGuard and AmneziaWG deliver TCP to a userspace stack, never to Windows.
package main

import (
	"bufio"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"
	"sync/atomic"
	"time"

	ac "github.com/amnezia-vpn/amneziawg-go/v3/conn"
	ad "github.com/amnezia-vpn/amneziawg-go/v3/device"
	at "github.com/amnezia-vpn/amneziawg-go/v3/tun"
	xnet "github.com/xtls/xray-core/common/net"
	xwg "github.com/xtls/xray-core/proxy/wireguard"
	wc "golang.zx2c4.com/wireguard/conn"
	wd "golang.zx2c4.com/wireguard/device"
	wt "golang.zx2c4.com/wireguard/tun"
)

var loop = netip.MustParseAddr("127.0.0.1")

// The stock UDP bindings listen on wildcard addresses. Only send replies
// to the same loopback endpoint that delivered an authenticated packet.
type localBind[E any, R ~func([][]byte, []int, []E) (int, error)] struct {
	conn *net.UDPConn
	port uint16
}

func (b *localBind[E, R]) Open(port uint16) ([]R, uint16, error) {
	if port != b.port {
		return nil, 0, os.ErrInvalid
	}
	sock, err := net.ListenUDP("udp4", net.UDPAddrFromAddrPort(netip.AddrPortFrom(loop, port)))
	if err != nil {
		return nil, 0, err
	}
	b.conn = sock
	recv := func(pkts [][]byte, sizes []int, eps []E) (int, error) {
		n, src, err := sock.ReadFromUDPAddrPort(pkts[0])
		if err != nil {
			return 0, err
		}
		if src.Addr() != loop {
			return 0, os.ErrInvalid
		}
		sizes[0] = n
		eps[0] = any(&ac.StdNetEndpoint{AddrPort: src}).(E)
		return 1, nil
	}
	return []R{recv}, port, nil
}
func (b *localBind[E, R]) Close() error {
	if b.conn == nil {
		return nil
	}
	err := b.conn.Close()
	b.conn = nil
	return err
}
func (*localBind[E, R]) SetMark(uint32) error            { return nil }
func (*localBind[E, R]) BatchSize() int                  { return 1 }
func (*localBind[E, R]) ParseEndpoint(string) (E, error) { var zero E; return zero, os.ErrInvalid }
func (b *localBind[E, R]) Send(pkts [][]byte, ep E) error {
	dst := any(ep).(*ac.StdNetEndpoint).AddrPort
	if dst.Addr() != loop || b.conn == nil {
		return os.ErrInvalid
	}
	for _, pkt := range pkts {
		if _, err := b.conn.WriteToUDPAddrPort(pkt, dst); err != nil {
			return err
		}
	}
	return nil
}

// The patched Xray stack exposes the Amnezia event type. A regular
// wireguard-go device gets its own equivalent event channel.
type standardTun struct {
	at.Device
	events chan wt.Event
}

func (t standardTun) Events() <-chan wt.Event { return t.events }
func (t standardTun) Close() error            { close(t.events); return t.Device.Close() }

type responder struct {
	tls   *tls.Config
	count atomic.Int32
}

func (s *responder) HandleConnection(c net.Conn, dst xnet.Destination) {
	// This callback receives decrypted packets from the in-memory stack.
	// Echo a single lab destination without ever dialing a UDP socket.
	if dst.Network == xnet.Network_UDP && dst.Address.String() == "10.77.0.1" && dst.Port == 7777 {
		defer c.Close()
		_, _ = io.CopyBuffer(c, c, make([]byte, 1500))
		return
	}
	if dst.Network != xnet.Network_TCP {
		c.Close()
		return
	}
	s.echo(c)
}
func (s *responder) echo(c net.Conn) {
	defer c.Close()
	c.SetDeadline(time.Now().Add(10 * time.Second))
	stream := tls.Server(c, s.tls)
	defer stream.Close()
	req, err := http.ReadRequest(bufio.NewReader(stream))
	if err != nil {
		return
	}
	defer req.Body.Close()
	s.count.Add(1)
	if req.Method != "POST" || req.URL.Path != "/" || req.ContentLength < 1 || req.ContentLength > 1<<20 {
		return
	}
	body := make([]byte, req.ContentLength)
	if _, err := io.ReadFull(req.Body, body); err != nil {
		return
	}
	fmt.Fprintf(stream, "HTTP/1.1 200 OK\r\nContent-Length: %d\r\nConnection: close\r\n\r\n", len(body))
	stream.Write(body)
}

type fixture struct {
	Certificate, Key string
	Port             uint16
	Engine, Config   string
	Count            int32
}
type virtualDevice interface {
	IpcSet(string) error
	Up() error
	Close()
}

func run() int {
	in := bufio.NewReader(io.LimitReader(os.Stdin, 65536))
	data, err := in.ReadBytes('\n')
	var f fixture
	if err != nil || json.Unmarshal(data, &f) != nil || f.Port < 1024 || f.Count < 1 {
		return 2
	}
	cert, err := tls.X509KeyPair([]byte(f.Certificate), []byte(f.Key))
	if err != nil {
		return 3
	}
	s := &responder{tls: &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS13,
		NextProtos: []string{"h2", "http/1.1"}}}
	switch f.Engine {
	case "HTTPS":
		ln, err := net.ListenTCP("tcp4", net.TCPAddrFromAddrPort(netip.AddrPortFrom(loop, f.Port)))
		if err != nil {
			return 4
		}
		defer ln.Close()
		go func() {
			for {
				c, err := ln.Accept()
				if err != nil {
					return
				}
				go s.echo(c)
			}
		}()
	case "WireGuard", "AmneziaWG":
		tun, _, err := xwg.CreateNetTUN([]netip.Addr{netip.MustParseAddr("10.77.0.1")}, nil, 1380, s)
		if err != nil {
			return 5
		}
		<-tun.Events()
		var dev virtualDevice
		if f.Engine == "WireGuard" {
			bind := &localBind[wc.Endpoint, wc.ReceiveFunc]{port: f.Port}
			dev = wd.NewDevice(standardTun{tun, make(chan wt.Event)}, bind, wd.NewLogger(wd.LogLevelSilent, ""))
		} else {
			bind := &localBind[ac.Endpoint, ac.ReceiveFunc]{port: f.Port}
			dev = ad.NewDevice(tun, bind, ad.NewLogger(ad.LogLevelSilent, ""))
		}
		defer dev.Close()
		if dev.IpcSet(f.Config) != nil || dev.Up() != nil {
			return 6
		}
	default:
		return 7
	}
	// The parent closes the pipe after all positive and negative probes.
	// Any additional HTTP request reaching the origin fails the case. A
	// REALITY peer also negotiates TLS with this local endpoint.
	_, _ = io.Copy(io.Discard, in)
	if s.count.Load() != f.Count {
		return 8
	}
	return 0
}

func main() {
	time.AfterFunc(90*time.Second, func() { os.Exit(9) })
	os.Exit(run())
}
