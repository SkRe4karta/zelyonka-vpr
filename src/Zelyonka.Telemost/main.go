// Command zelyonka-telemost joins a specified meeting as a visible guest.
// It transports one existing WireGuard peer. It never accepts a destination
// address from the meeting and has no general proxy or public listener.
package main

import (
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/pion/webrtc/v4"
	"zelyonka.telemost/internal/pion"
	joiner "zelyonka.telemost/internal/pion/guest"
	"zelyonka.telemost/internal/tunnel"
)

const (
	version          = "zv-guest-wg-1"
	probeLen         = 1360 // WG with a 1280 byte inner MTU must fit in this round trip.
	msgPing     byte = 0x71
	msgPong     byte = 0x72
	msgToServer byte = 0x73
	msgToClient byte = 0x74
)

type config struct {
	Protocol string
	Mode     string
	Room     struct{ ID string }
	Auth     struct{ Provider string }
	Crypto   struct{ Key string }
	Wire     struct{ Port int }
	Video    struct {
		Fps   int
		Batch int
	}
}

var roomPattern = regexp.MustCompile("^[A-Za-z0-9_-]{3,160}$")
var pipePattern = regexp.MustCompile(`^\\\\\.\\pipe\\zv-room-[0-9a-f]{32}$`)

func parse(b []byte, server bool) (config, []byte, error) {
	var c config
	var bad = errors.New("invalid guest config")
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	if len(b) > 4096 || dec.Decode(&c) != nil || dec.Decode(new(any)) != io.EOF ||
		c.Protocol != version || c.Auth.Provider != "telemost" || !roomPattern.MatchString(c.Room.ID) ||
		server && c.Mode != "srv" || !server && c.Mode != "cnc" ||
		c.Wire.Port < 1024 || c.Wire.Port > 65535 || c.Video.Fps < 10 || c.Video.Fps > 60 || c.Video.Batch < 1 || c.Video.Batch > 16 {
		return config{}, nil, bad
	}
	key, err := hex.DecodeString(c.Crypto.Key)
	if err != nil || len(key) != 32 || bytes.Equal(key, make([]byte, 32)) {
		return config{}, nil, bad
	}
	c.Crypto.Key = ""
	return c, key, nil
}

func readConfig(server bool) (config, []byte, error) {
	var invalid = errors.New("invalid input")
	if len(os.Args) != 2 {
		return config{}, nil, invalid
	}
	path := os.Args[1]
	dir := os.Getenv("CREDENTIALS_DIRECTORY")
	if server {
		if !filepath.IsAbs(dir) || path != filepath.Join(dir, "config") {
			return config{}, nil, invalid
		}
	} else if runtime.GOOS != "windows" || !pipePattern.MatchString(path) {
		return config{}, nil, invalid
	}
	file, err := os.Open(path)
	if err != nil {
		return config{}, nil, invalid
	}
	defer file.Close()
	raw, err := io.ReadAll(io.LimitReader(file, 4097))
	defer clear(raw)
	if err != nil {
		return config{}, nil, invalid
	}
	return parse(raw, server)
}

type manager struct {
	server  bool
	port    int
	started sync.Once
	denied  atomic.Bool
	proved  atomic.Bool
}

func (m *manager) EmitStatus(stage string) {
	switch stage {
	case "ready":
		fmt.Fprintln(os.Stderr, "guest media ready")
	case "lost":
		fmt.Fprintln(os.Stderr, "guest disconnected")
	}
}
func (m *manager) EmitStatusError(problem string) {
	switch {
	case strings.Contains(problem, "status 401"), strings.Contains(problem, "status 403"), strings.Contains(problem, "status 404"), strings.Contains(problem, "waiting room"):
		m.denied.Store(true)
		fmt.Fprintln(os.Stderr, "guest admission refused")
	case strings.Contains(problem, "certificate"):
		fmt.Fprintln(os.Stderr, "guest certificate error")
	default:
		fmt.Fprintln(os.Stderr, "guest connection error")
	}
}
func (m *manager) ConfigureSettingEngine(e *webrtc.SettingEngine) {
	e.SetNetworkTypes([]webrtc.NetworkType{webrtc.NetworkTypeUDP4, webrtc.NetworkTypeTCP4})
	e.SetInterfaceFilter(func(name string) bool {
		v := strings.ToLower(name)
		for _, prefix := range []string{"zv", "wg", "docker", "veth", "br-"} {
			if strings.HasPrefix(v, prefix) {
				return false
			}
		}
		return !strings.Contains(v, "tun")
	})
}
func resolve(host string) (string, error) {
	ips, err := net.LookupIP(host)
	if err != nil {
		return "", err
	}
	for _, a := range ips {
		if a.To4() != nil && a.IsGlobalUnicast() && !a.IsPrivate() {
			return a.String(), nil
		}
	}
	return "", errors.New("no public address")
}

// No room IDs, link credentials, provider messages or packet contents in logs.
func observe(f string, _ ...any) {
	switch f {
	case "guest state confirmed", "guest state failed", "guest state dns failed",
		"guest control remote closed", "guest control unexpected eof", "guest control remote error",
		"guest control reset", "guest control aborted", "guest control timeout", "guest control read failed", "guest control write failed":
		if runtime.GOOS == "windows" {
			fmt.Fprintln(os.Stderr, f)
		}
	case "api_ready":
		fmt.Fprintln(os.Stderr, "guest joined")
	case "socket_error":
		fmt.Fprintln(os.Stderr, "guest websocket error")
	}
}

// Set by the Windows build. The service uses its native network settings.
var configureGuest = func(*joiner.TelemostHeadlessJoiner) {}
var retryInPlace func(config, []byte, string, *manager) bool

func main() {
	log.SetOutput(io.Discard)
	// Offline compatibility check for C# JSON. Never joins a meeting.
	if len(os.Args) == 2 && (os.Args[1] == "--check-srv" || os.Args[1] == "--check-cnc") {
		b, readErr := io.ReadAll(io.LimitReader(os.Stdin, 4097))
		_, key, err := parse(b, os.Args[1] == "--check-srv")
		clear(b)
		clear(key)
		if readErr != nil || err != nil {
			os.Exit(2)
		}
		return
	}
	srv := runtime.GOOS == "linux"
	cfg, key, err := readConfig(srv)
	if err != nil {
		fmt.Fprintln(os.Stderr, "guest invalid config")
		os.Exit(2)
	}
	defer clear(key)
	m := &manager{server: srv, port: cfg.Wire.Port}
	name := "zelenoglasska - PC"
	if srv {
		name = "zelenoglasska - VPS"
	}
	if !srv && retryInPlace != nil && retryInPlace(cfg, key, name, m) {
		return
	}
	j := joiner.NewTelemostHeadlessJoiner(observe, resolve, m, m, pion.AddTunnelTracks, pion.ReadTrack)
	configureGuest(j)
	j.Secret = key
	j.OnConnected = func(t tunnel.DataTunnel) { m.started.Do(func() { m.start(t) }) }
	j.Run(cfg.Room.ID, name, cfg.Video.Fps, cfg.Video.Batch)
	if m.denied.Load() {
		return
	}
	// No retry loop on the service, in diagnostics, or with auto-retry off.
	os.Exit(1)
}

// The guest transports only standard WireGuard datagrams. WireGuard itself
// validates peer identity and message integrity at the actual endpoints.
func validWG(d []byte) bool {
	if len(d) < 32 || len(d) > 1312 || d[1] != 0 || d[2] != 0 || d[3] != 0 {
		return false
	}
	switch d[0] {
	case 1:
		return len(d) == 148
	case 2:
		return len(d) == 92
	case 3:
		return len(d) == 64
	case 4:
		return true
	}
	return false
}

type challenge struct {
	mu      sync.Mutex
	pending map[[32]byte]time.Time
	last    time.Time
}

func (c *challenge) issue(now time.Time) []byte {
	buf := make([]byte, probeLen)
	rand.Read(buf)
	buf[0] = msgPing
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.pending == nil {
		c.pending = make(map[[32]byte]time.Time)
	}
	for id, t := range c.pending {
		if now.Sub(t) > 6*time.Second {
			delete(c.pending, id)
		}
	}
	c.pending[[32]byte(buf[1:33])] = now
	return buf
}
func (c *challenge) accept(buf []byte, now time.Time) bool {
	if len(buf) != probeLen || buf[0] != msgPong {
		return false
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	id := [32]byte(buf[1:33])
	at, ok := c.pending[id]
	delete(c.pending, id)
	if !ok || now.Sub(at) > 6*time.Second {
		return false
	}
	c.last = now
	return true
}
func (c *challenge) expired(now time.Time) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return !c.last.IsZero() && now.Sub(c.last) > 21*time.Second
}

func fail(reason string) {
	fmt.Fprintln(os.Stderr, reason)
	os.Exit(1)
}

func openReady(port int) {
	// This listener carries no data. Its owning PID is checked before starting
	// the authenticated SOCKS service in the independent WireGuard process.
	ln, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: port})
	if err != nil {
		fail("guest local port busy")
	}
	fmt.Fprintln(os.Stderr, "guest authenticated peer")
	go func() {
		for {
			p, e := ln.AcceptTCP()
			if e != nil {
				fail("guest local port closed")
			}
			p.Close()
		}
	}()
}

type datagrams interface {
	SendData([]byte)
	SetOnData(func([]byte))
}

func (m *manager) start(t datagrams) {
	var sock *net.UDPConn
	var err error
	peer := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: m.port}
	if m.server {
		sock, err = net.DialUDP("udp4", nil, peer)
	} else {
		sock, err = net.ListenUDP("udp4", peer)
	}
	if err != nil {
		fail("guest local socket failed")
	}
	var srcPort atomic.Int32
	var ready atomic.Bool
	var check challenge
	t.SetOnData(func(b []byte) {
		if len(b) < 2 || len(b) > probeLen {
			return
		}
		if m.server {
			switch b[0] {
			case msgPing:
				if len(b) != probeLen {
					return
				}
				pong := bytes.Clone(b)
				pong[0] = msgPong
				t.SendData(pong)
			case msgToServer:
				if validWG(b[1:]) {
					_, _ = sock.Write(b[1:])
				}
			}
			return
		}
		switch b[0] {
		case msgPong:
			if check.accept(b, time.Now()) && ready.CompareAndSwap(false, true) {
				m.proved.Store(true)
				openReady(m.port)
			}
		case msgToClient:
			if port := srcPort.Load(); port > 0 && ready.Load() && validWG(b[1:]) {
				_, _ = sock.WriteToUDP(b[1:], &net.UDPAddr{IP: peer.IP, Port: int(port)})
			}
		}
	})
	if !m.server {
		go func() {
			start := time.Now()
			for {
				now := time.Now()
				if !ready.Load() && now.Sub(start) > 42*time.Second || check.expired(now) {
					fail("guest peer timeout")
				}
				t.SendData(check.issue(now))
				if ready.Load() {
					time.Sleep(3 * time.Second)
				} else {
					time.Sleep(400 * time.Millisecond)
				}
			}
		}()
	}
	go func() {
		buf := make([]byte, 2048)
		for {
			n, src, e := sock.ReadFromUDP(buf[1:])
			if e != nil {
				if !m.server {
					fail("guest local read failed")
				}
				time.Sleep(time.Second)
				continue
			}
			if !src.IP.Equal(peer.IP) || !validWG(buf[1:n+1]) {
				continue
			}
			if m.server {
				buf[0] = msgToClient
			} else {
				if !ready.Load() {
					continue
				}
				port := int32(src.Port)
				if srcPort.Load() == 0 && buf[1] == 1 {
					srcPort.CompareAndSwap(0, port)
				}
				if srcPort.Load() != port {
					continue
				}
				buf[0] = msgToServer
			}
			t.SendData(bytes.Clone(buf[:n+1]))
		}
	}()
}
