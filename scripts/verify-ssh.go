// Isolated SSH.NET integration fixture. It binds an ephemeral loopback port,
// accepts only a fresh test identity, and never invokes an OS shell. No file
// received through SSH is written to disk or executed.
package main

import (
	"archive/tar"
	"bufio"
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/crypto/ssh"
)

type fixture struct {
	Port                       int
	Fingerprint, Password, Key string
}
type record struct {
	owner, digest, kind, port, image string
	running                          bool
}
type sandbox struct {
	mu    sync.Mutex
	units map[string]record
	auth  atomic.Int32
}

func hash(data []byte) string { return fmt.Sprintf("%x", sha256.Sum256(data)) }
func require(err error) {
	if err != nil {
		panic("test fixture initialization failed")
	}
}
func main() {
	// Limit lifetime even if a test process exits unexpectedly.
	time.AfterFunc(100*time.Second, func() { os.Exit(2) })
	s := &sandbox{units: map[string]record{}}
	_, private, err := ed25519.GenerateKey(rand.Reader)
	require(err)
	host, err := ssh.NewSignerFromKey(private)
	require(err)
	public, identity, err := ed25519.GenerateKey(rand.Reader)
	require(err)
	key, err := ssh.NewPublicKey(public)
	require(err)
	pass := make([]byte, 24)
	_, err = rand.Read(pass)
	require(err)
	password := hex.EncodeToString(pass)
	block, err := ssh.MarshalPrivateKeyWithPassphrase(identity, "loopback", []byte(password))
	require(err)
	deny := errors.New("fixture only")
	cfg := &ssh.ServerConfig{
		PasswordCallback: func(c ssh.ConnMetadata, p []byte) (*ssh.Permissions, error) {
			s.auth.Add(1)
			if c.User() == "fixture" && string(p) == password {
				return nil, nil
			}
			return nil, deny
		},
		PublicKeyCallback: func(c ssh.ConnMetadata, p ssh.PublicKey) (*ssh.Permissions, error) {
			s.auth.Add(1)
			if c.User() == "fixture" && bytes.Equal(p.Marshal(), key.Marshal()) {
				return nil, nil
			}
			return nil, deny
		},
	}
	cfg.AddHostKey(host)
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	require(err)
	defer listener.Close()
	go func() {
		for {
			raw, err := listener.Accept()
			if err != nil {
				return
			}
			go s.handle(raw, cfg)
		}
	}()
	require(json.NewEncoder(os.Stdout).Encode(fixture{listener.Addr().(*net.TCPAddr).Port,
		ssh.FingerprintSHA256(host.PublicKey()), password, string(pem.EncodeToMemory(block))}))
	input := bufio.NewScanner(os.Stdin)
	for input.Scan() {
		if input.Text() != "counts" {
			return
		}
		s.mu.Lock()
		fmt.Printf("%d %d\n", s.auth.Load(), len(s.units))
		s.mu.Unlock()
	}
}
func (s *sandbox) handle(raw net.Conn, cfg *ssh.ServerConfig) {
	defer raw.Close()
	raw.SetDeadline(time.Now().Add(40 * time.Second))
	conn, channels, requests, err := ssh.NewServerConn(raw, cfg)
	if err != nil {
		return
	}
	defer conn.Close()
	go ssh.DiscardRequests(requests)
	for ch := range channels {
		if ch.ChannelType() != "session" {
			ch.Reject(ssh.Prohibited, "fixture")
			continue
		}
		channel, reqs, err := ch.Accept()
		if err != nil {
			return
		}
		go func() {
			defer channel.Close()
			for request := range reqs {
				var message struct{ Input string }
				if request.Type != "exec" || ssh.Unmarshal(request.Payload, &message) != nil {
					request.Reply(false, nil)
					continue
				}
				request.Reply(true, nil)
				out, status := s.reply(channel, message.Input)
				io.WriteString(channel, out)
				channel.CloseWrite()
				channel.SendRequest("exit-status", false, ssh.Marshal(struct{ Code uint32 }{status}))
				return
			}
		}()
	}
}

func (s *sandbox) reply(in io.Reader, message string) (string, uint32) {
	cut := strings.LastIndex(message, "' zv ")
	if cut < 0 {
		return "", 25
	}
	args := strings.Fields(message[cut+5:])
	if len(args) < 3 || !strings.HasPrefix(args[0], "zv") || len(args[0]) != 15 {
		return "", 25
	}
	id := args[0]
	s.mu.Lock()
	defer s.mu.Unlock()
	item, exists := s.units[id]
	provision := args[1] == "wg" || args[1] == "awg" || args[1] == "rtc"
	if provision && (len(args) == 3 || len(args) == 6) {
		if exists {
			return "", 14
		}
		if len(args) == 6 {
			if args[1] != "rtc" || args[2] != "0" || len(args[3]) != 32 {
				return "", 37
			}
			peer, found := s.units["zv"+args[3][:13]]
			if !found || !peer.running || peer.kind != "wg" || peer.owner != args[3] ||
				peer.port != args[4] || peer.digest != args[5] {
				return "", 37
			}
		}
		if args[2] == "51822" {
			return "suggest=51823\n", 18
		}
		return "platform=debian 12\nforward=0\nroute=10.16.0.0/24\npackages=\npanel=yes\nzv=checked\n", 0
	}
	if len(args) < 5 {
		return "", 25
	}
	if provision {
		if len(args) != 5 {
			return "", 25
		}
		if exists {
			return "", 14
		}
		data, err := io.ReadAll(io.LimitReader(in, 64<<20))
		if err != nil || hash(data) != args[2] {
			return "", 22
		}
		r := tar.NewReader(bytes.NewReader(data))
		for {
			h, err := r.Next()
			if err == io.EOF {
				break
			}
			if err != nil || h.Typeflag != tar.TypeReg {
				return "", 22
			}
			switch h.Name {
			case "owner", "config":
				content, err := io.ReadAll(io.LimitReader(r, 128<<10))
				if err != nil {
					return "", 22
				}
				if h.Name == "owner" {
					item.owner = strings.TrimSpace(string(content))
				} else {
					item.digest = hash(content)
				}
			case "engine":
				h := sha256.New()
				if _, err := io.Copy(h, r); err != nil {
					return "", 22
				}
				item.image = hex.EncodeToString(h.Sum(nil))
			case "network", "unit", "apply.py":
			default:
				return "", 22
			}
		}
		if item.owner == "" || item.digest == "" {
			return "", 22
		}
		item.kind, item.port = args[1], args[4]
		item.running = true
		s.units[id] = item
		return "zv=installed\n", 0
	}
	if !exists || item.owner != args[1] {
		return "", 25
	}
	if item.digest != args[4] && item.digest != args[3] {
		return "", 30
	}
	// Match the production management contract, including its trusted image.
	// A six-argument wire status is distinct from a guest pre-flight.
	switch {
	case args[2] == "stop":
		if len(args) != 5 {
			return "", 25
		}
	case item.kind == "rtc":
		if len(args) < 7 || (args[5] != "rtc" && args[5] != "guest") || args[6] != item.image {
			return "", 22
		}
		want := 7
		if args[5] == "guest" && args[2] == "status" {
			want = 9
		}
		if len(args) != want {
			return "", 25
		}
	case len(args) != 6 || args[5] != "wire":
		return "", 25
	}
	switch args[2] {
	case "status":
	case "start", "restart":
		item.running = true
	case "stop":
		item.running = false
	case "meeting":
		data, err := io.ReadAll(io.LimitReader(in, 128<<10))
		if err != nil || hash(data) != args[3] {
			return "", 22
		}
		item.digest = hash(data)
		item.running = true
	default:
		return "", 25
	}
	s.units[id] = item
	state := "stopped"
	if item.running {
		state = "running"
	}
	return "zv=" + state + "\ndigest=" + item.digest + "\n", 0
}
