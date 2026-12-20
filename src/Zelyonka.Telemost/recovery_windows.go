//go:build windows

package main

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"io"
	"mime"
	"net"
	"net/http"
	"os"
	"strings"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

// Only the verified Windows guest, while the broker is repairing an
// established protected session. The Linux service keeps its own resolver.
// This process has no DNS listener. No application DNS is forwarded here.
const recoveryURL = "https://1.1.1.1/dns-query"

func init() {
	if os.Getenv("ZV_TELEMOST_RECOVERY_DOH") != "1" || len(os.Args) != 2 || !pipePattern.MatchString(os.Args[1]) {
		return
	}
	net.DefaultResolver = protectedResolver(0)
}

// For in-place recovery the TUN still exists. Bind even the resolver's
// own HTTPS socket to the selected uplink in this case.
func protectedResolver(index uint32) *net.Resolver {
	dialer := &net.Dialer{Timeout: 4 * time.Second}
	if index != 0 {
		dialer.Control = bindControl(index)
	}
	client := &http.Client{
		Transport: &http.Transport{
			DialContext:            dialer.DialContext,
			TLSHandshakeTimeout:    4 * time.Second,
			MaxResponseHeaderBytes: 16 << 10,
			DisableCompression:     true,
			IdleConnTimeout:        20 * time.Second,
			MaxConnsPerHost:        4,
		},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		Timeout:       5 * time.Second,
	}
	return recoveryResolver(client)
}

func recoveryResolver(client *http.Client) *net.Resolver {
	return &net.Resolver{
		PreferGo: true,
		Dial: func(ctx context.Context, _, _ string) (net.Conn, error) {
			// A stream (not PacketConn) tells net.Resolver to frame one
			// question with a two-byte length. The other end stays in memory.
			r, w := net.Pipe()
			go serveRecovery(ctx, w, client)
			return r, nil
		},
	}
}

func serveRecovery(parent context.Context, pipe net.Conn, client *http.Client) {
	defer pipe.Close()
	ctx, cancel := context.WithTimeout(parent, 5*time.Second)
	defer cancel()
	stop := context.AfterFunc(ctx, func() { pipe.Close() })
	defer stop()
	var head [2]byte
	if _, err := io.ReadFull(pipe, head[:]); err != nil {
		return
	}
	n := binary.BigEndian.Uint16(head[:])
	if n < 17 || n > 1536 {
		return
	}
	raw := make([]byte, n)
	if _, err := io.ReadFull(pipe, raw); err != nil {
		return
	}
	answer, err := recoveryExchange(ctx, client, raw)
	if err != nil {
		return
	}
	binary.BigEndian.PutUint16(head[:], uint16(len(answer)))
	if _, err := pipe.Write(head[:]); err == nil {
		_, _ = pipe.Write(answer)
	}
}

// Restrict the resolver to conference infrastructure. Never pass an EDNS
// client subnet, search suffix, credentials or provider-supplied URL.
func conferenceHost(name string) bool {
	name = strings.TrimSuffix(strings.ToLower(name), ".")
	if !strings.HasSuffix(name, ".yandex.ru") && !strings.HasSuffix(name, ".yandex.net") &&
		!strings.HasSuffix(name, ".yandex.com") && !strings.HasSuffix(name, ".yandexcloud.net") {
		return false
	}
	if len(name) > 253 {
		return false
	}
	for _, label := range strings.Split(name, ".") {
		if len(label) == 0 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for _, c := range label {
			if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-') {
				return false
			}
		}
	}
	return true
}

var errBootstrap = errors.New("conference DNS unavailable")

func recoveryExchange(ctx context.Context, client *http.Client, packet []byte) ([]byte, error) {
	var parser dnsmessage.Parser
	h, err := parser.Start(packet)
	if err != nil || h.Response || h.OpCode != 0 || h.Truncated {
		return nil, errBootstrap
	}
	q, err := parser.Question()
	if err != nil || parser.SkipQuestion() != dnsmessage.ErrSectionDone || q.Class != dnsmessage.ClassINET ||
		(q.Type != dnsmessage.TypeA && q.Type != dnsmessage.TypeAAAA) || !conferenceHost(q.Name.String()) {
		return nil, errBootstrap
	}
	query := dnsmessage.Message{
		Header:    dnsmessage.Header{ID: h.ID, RecursionDesired: true},
		Questions: []dnsmessage.Question{q},
	}
	body, err := query.Pack()
	if err != nil {
		return nil, errBootstrap
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, recoveryURL, bytes.NewReader(body))
	if err != nil {
		return nil, errBootstrap
	}
	req.Header.Set("Accept", "application/dns-message")
	req.Header.Set("Content-Type", "application/dns-message")
	res, err := client.Do(req)
	if err != nil {
		return nil, errBootstrap
	}
	defer res.Body.Close()
	media, _, err := mime.ParseMediaType(res.Header.Get("Content-Type"))
	if err != nil || res.StatusCode != http.StatusOK || media != "application/dns-message" {
		return nil, errBootstrap
	}
	data, err := io.ReadAll(io.LimitReader(res.Body, 8193))
	if err != nil || len(data) > 8192 {
		return nil, errBootstrap
	}
	var reply dnsmessage.Parser
	header, err := reply.Start(data)
	if err != nil || !header.Response || header.OpCode != 0 || header.ID != h.ID || header.Truncated {
		return nil, errBootstrap
	}
	got, err := reply.Question()
	if err != nil || reply.SkipQuestion() != dnsmessage.ErrSectionDone ||
		got.Type != q.Type || got.Class != q.Class || !strings.EqualFold(got.Name.String(), q.Name.String()) {
		return nil, errBootstrap
	}
	return data, nil
}
