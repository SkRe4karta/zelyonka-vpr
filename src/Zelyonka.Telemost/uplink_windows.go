//go:build windows

package main

import (
	"context"
	"errors"
	"math/bits"
	"net"
	"os"
	"strconv"
	"sync"
	"syscall"
	"time"

	joiner "zelyonka.telemost/internal/pion/guest"
)

// This is per TCP socket. Do not install routes, change the system DNS,
// or alter the dialer used by application traffic inside WireGuard.
func init() {
	configureGuest = func(j *joiner.TelemostHeadlessJoiner) {
		key := os.Getenv("ZV_TELEMOST_UPLINK")
		if len(os.Args) != 2 || !pipePattern.MatchString(os.Args[1]) || key == "" {
			return
		}
		index, err := strconv.ParseUint(key, 10, 31)
		if err != nil || index == 0 {
			fail("guest invalid config")
		}
		configureConference(j, uint32(index), nil)
	}
}

func configureConference(j *joiner.TelemostHeadlessJoiner, index uint32, resolver *net.Resolver) {
	dialer := &net.Dialer{Timeout: 9 * time.Second, KeepAlive: 15 * time.Second, Control: bindControl(index), Resolver: resolver}
	j.ControlDial = (&conferenceTCP{dial: dialer.DialContext}).open
	if resolver != nil {
		j.ResolveFn = func(host string) (string, error) {
			ctx, cancel := context.WithTimeout(context.Background(), 6*time.Second)
			defer cancel()
			ips, err := resolver.LookupIP(ctx, "ip4", host)
			if err != nil {
				return "", err
			}
			for _, ip := range ips {
				if ip.To4() != nil && ip.IsGlobalUnicast() && !ip.IsPrivate() {
					return ip.String(), nil
				}
			}
			return "", errControlAddress
		}
	}
}

func bindControl(index uint32) func(string, string, syscall.RawConn) error {
	return func(network, _ string, raw syscall.RawConn) error {
		if network != "tcp4" || index == 0 {
			return errControlAddress
		}
		// IP_UNICAST_IF takes the DWORD in network byte order on Windows.
		const ipUnicastIf = 31
		var result error
		if err := raw.Control(func(fd uintptr) {
			result = syscall.SetsockoptInt(syscall.Handle(fd), syscall.IPPROTO_IP, ipUnicastIf, int(bits.ReverseBytes32(index)))
		}); err != nil {
			return err
		}
		return result
	}
}

var errControlAddress = errors.New("invalid meeting endpoint")

type conferenceTCP struct {
	dial    func(context.Context, string, string) (net.Conn, error)
	mu      sync.Mutex
	apiPeer string
}

const conferenceAPI = "cloud-api.yandex.ru:443"

// Reuse the API endpoint discovered before Windows attached the adapter.
// The request URL, SNI and TLS verification always use the original hostname.
// If the endpoint is no longer reachable use a fresh lookup of that host.
func (c *conferenceTCP) open(ctx context.Context, network, addr string) (net.Conn, error) {
	host, port, err := net.SplitHostPort(addr)
	n, portErr := strconv.ParseUint(port, 10, 16)
	if (network != "tcp" && network != "tcp4") || err != nil || portErr != nil || n == 0 || !conferenceHost(host) {
		return nil, errControlAddress
	}
	if addr != conferenceAPI {
		return c.dial(ctx, "tcp4", addr)
	}
	c.mu.Lock()
	endpoint := c.apiPeer
	c.mu.Unlock()
	if endpoint != "" {
		limit, cancel := context.WithTimeout(ctx, 3*time.Second)
		conn, err := c.dial(limit, "tcp4", endpoint)
		cancel()
		if err == nil {
			return conn, nil
		}
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
	}
	conn, err := c.dial(ctx, "tcp4", addr)
	if err != nil {
		return nil, err
	}
	if remote, ok := conn.RemoteAddr().(*net.TCPAddr); ok && remote.Port == 443 && remote.IP.To4() != nil && remote.IP.IsGlobalUnicast() && !remote.IP.IsPrivate() {
		c.mu.Lock()
		c.apiPeer = remote.String()
		c.mu.Unlock()
	}
	return conn, nil
}
