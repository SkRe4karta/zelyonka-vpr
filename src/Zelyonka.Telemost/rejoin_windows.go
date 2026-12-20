//go:build windows

package main

import (
	"fmt"
	"io"
	"os"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"zelyonka.telemost/internal/pion"
	joiner "zelyonka.telemost/internal/pion/guest"
	"zelyonka.telemost/internal/tunnel"
)

// One local UDP port and one WireGuard process outlive a short interruption
// of the meeting. No application packet is queued during an interruption.
// The normal heartbeat deadline still limits the whole recovery attempt.
type mediaGeneration struct {
	media  datagrams
	proof  challenge
	active atomic.Bool
	done   chan struct{}
}

type guestLink struct {
	mu      sync.RWMutex
	current *mediaGeneration
	deliver func([]byte)
}

func (l *guestLink) SetOnData(fn func([]byte)) {
	l.mu.Lock()
	l.deliver = fn
	l.mu.Unlock()
}

func (l *guestLink) SendData(data []byte) {
	l.mu.RLock()
	g := l.current
	l.mu.RUnlock()
	if g != nil && g.active.Load() {
		g.media.SendData(data)
	}
}

func (l *guestLink) detach() bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.current == nil {
		return false
	}
	g := l.current
	l.current = nil
	close(g.done)
	return g.active.Swap(false)
}

func (l *guestLink) attach(media datagrams, reconnect bool, confirmed func()) {
	g := &mediaGeneration{media: media, done: make(chan struct{})}
	// On first admission manager.start performs the normal readiness check.
	// A replacement must prove possession of the same room key independently.
	g.active.Store(!reconnect)
	l.mu.Lock()
	l.current = g
	l.mu.Unlock()
	media.SetOnData(func(data []byte) {
		l.mu.RLock()
		defer l.mu.RUnlock()
		if l.current != g {
			return
		}
		if !g.active.Load() {
			if g.proof.accept(data, time.Now()) && g.active.CompareAndSwap(false, true) {
				confirmed()
			}
			return
		}
		if l.deliver != nil {
			l.deliver(data)
		}
	})
	if !reconnect {
		return
	}
	go func() {
		ticker := time.NewTicker(400 * time.Millisecond)
		defer ticker.Stop()
		for !g.active.Load() {
			select {
			case <-g.done:
				return
			default:
			}
			media.SendData(g.proof.issue(time.Now()))
			select {
			case <-g.done:
				return
			case <-ticker.C:
			}
		}
	}()
}

// Read a single bounded grant over the private stdin inherited from the
// broker. EOF, an invalid message or no WFP guard means no in-place retry.
func readGrant(in io.Reader) uint32 {
	var grant [2]byte
	if _, err := io.ReadFull(in, grant[:]); err != nil || grant[0] != 'R' || grant[1] < 1 || grant[1] > 10 {
		return 0
	}
	return uint32(grant[1])
}

type meetingAttempt struct {
	manager *manager
	mu      sync.Mutex
	first   string
	fatal   atomic.Bool
}

func (a *meetingAttempt) EmitStatus(stage string) {
	if stage != "lost" {
		a.manager.EmitStatus(stage)
	}
}

func (a *meetingAttempt) EmitStatusError(problem string) {
	a.fatal.Store(true)
	a.manager.EmitStatusError(problem)
}

func (a *meetingAttempt) record(event string, args ...any) {
	if strings.HasPrefix(event, "guest control ") {
		a.mu.Lock()
		if a.first == "" {
			a.first = event
		}
		a.mu.Unlock()
		return
	}
	observe(event, args...)
}

func (a *meetingAttempt) reason() string {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.first
}

func transientControl(event string) bool {
	switch event {
	case "guest control write failed", "guest control read failed", "guest control reset",
		"guest control timeout", "guest control unexpected eof", "guest control aborted":
		return true
	default:
		return false
	}
}

func init() { retryInPlace = runDesktopGuest }

func runDesktopGuest(cfg config, key []byte, name string, m *manager) bool {
	if len(os.Args) != 2 || !pipePattern.MatchString(os.Args[1]) {
		return false
	}
	index, err := strconv.ParseUint(os.Getenv("ZV_TELEMOST_UPLINK"), 10, 31)
	if err != nil || index == 0 {
		return false
	}

	var limit atomic.Uint32
	go func() { limit.Store(readGrant(os.Stdin)) }()
	var link guestLink
	var retries uint32
	var previous time.Time
	rejoining := false
	for {
		a := &meetingAttempt{manager: m}
		j := joiner.NewTelemostHeadlessJoiner(a.record, resolve, a, m, pion.AddTunnelTracks, pion.ReadTrack)
		if rejoining {
			configureConference(j, uint32(index), protectedResolver(uint32(index)))
		} else {
			configureConference(j, uint32(index), nil)
		}
		j.Secret = key
		resumed := rejoining
		j.OnConnected = func(t tunnel.DataTunnel) {
			link.attach(t, resumed, func() { fmt.Fprintln(os.Stderr, "guest resumed") })
			m.started.Do(func() { m.start(&link) })
		}
		j.Run(cfg.Room.ID, name, cfg.Video.Fps, cfg.Video.Batch)
		hadLink := link.detach()
		reason := a.reason()
		if previous.IsZero() || time.Since(previous) > 2*time.Minute {
			retries = 0
		}
		if !hadLink || !m.proved.Load() || a.fatal.Load() || m.denied.Load() ||
			!transientControl(reason) || retries >= limit.Load() {
			observe(reason)
			m.EmitStatus("lost")
			return true
		}
		retries++
		previous = time.Now()
		fmt.Fprintln(os.Stderr, "guest rejoining", strings.TrimPrefix(reason, "guest control "))
		time.Sleep(1500 * time.Millisecond)
		rejoining = true
	}
}
