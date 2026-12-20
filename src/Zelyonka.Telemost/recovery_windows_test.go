//go:build windows

package main

import (
	"bytes"
	"context"
	"io"
	"net/http"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

type testResolverTransport func(*http.Request) (*http.Response, error)

func (f testResolverTransport) RoundTrip(req *http.Request) (*http.Response, error) { return f(req) }

func recoveryQuestion(host string, kind dnsmessage.Type) dnsmessage.Message {
	return dnsmessage.Message{
		Header:    dnsmessage.Header{ID: 42, RecursionDesired: true},
		Questions: []dnsmessage.Question{{Name: dnsmessage.MustNewName(host), Type: kind, Class: dnsmessage.ClassINET}},
	}
}

func TestRecoveryGoResolver(t *testing.T) {
	var count atomic.Int32
	client := &http.Client{Transport: testResolverTransport(func(r *http.Request) (*http.Response, error) {
		count.Add(1)
		if r.Method != "POST" || r.URL.String() != "https://1.1.1.1/dns-query" ||
			r.Header.Get("Content-Type") != "application/dns-message" || r.Header.Get("Accept") != "application/dns-message" {
			t.Error("unexpected DNS request")
			return nil, errBootstrap
		}
		b, err := io.ReadAll(r.Body)
		r.Body.Close()
		var m dnsmessage.Message
		if err != nil || m.Unpack(b) != nil || len(m.Questions) != 1 || len(m.Additionals) != 0 ||
			m.Questions[0].Name.String() != "cloud-api.yandex.ru." || m.Questions[0].Type != dnsmessage.TypeA {
			t.Error("unexpected DNS question")
			return nil, errBootstrap
		}
		m.Response = true
		m.RecursionAvailable = true
		m.Answers = []dnsmessage.Resource{{Header: dnsmessage.ResourceHeader{Name: m.Questions[0].Name, Class: dnsmessage.ClassINET, TTL: 20}, Body: &dnsmessage.AResource{A: [4]byte{203, 0, 113, 53}}}}
		packed, err := m.Pack()
		if err != nil {
			return nil, err
		}
		return &http.Response{StatusCode: 200, Header: http.Header{"Content-Type": {"application/dns-message"}}, Body: io.NopCloser(bytes.NewReader(packed))}, nil
	})}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	ips, err := recoveryResolver(client).LookupIP(ctx, "ip4", "cloud-api.yandex.ru.")
	if err != nil || len(ips) != 1 || ips[0].String() != "203.0.113.53" || count.Load() != 1 {
		t.Fatalf("resolver failed, requests=%d error=%v", count.Load(), err)
	}
}

func TestRecoveryScope(t *testing.T) {
	for _, h := range []string{"cloud-api.yandex.ru.", "Media.YANDEX.NET", "m.yandex.com", "s.yandexcloud.net."} {
		if !conferenceHost(h) {
			t.Fatal("valid service host rejected")
		}
	}
	for _, h := range []string{"yandex.ru.", "notyandex.ru.", "localhost.", "a.yandex.ru.invalid.", "-a.yandex.ru.", "a..yandex.ru.", "x.yandex.ru.lan.", "x.yandex.ru..", "*.yandex.ru.", "a_.yandex.ru.", "127.0.0.1"} {
		if conferenceHost(h) {
			t.Fatal("unrelated name accepted")
		}
	}
	client := &http.Client{Transport: testResolverTransport(func(*http.Request) (*http.Response, error) {
		t.Error("unrelated query sent")
		return nil, errBootstrap
	})}
	first := recoveryQuestion("cloud-api.yandex.ru.", dnsmessage.TypeA)
	two := first
	two.Questions = append(two.Questions, first.Questions[0])
	reply := first
	reply.Response = true
	for _, m := range []dnsmessage.Message{recoveryQuestion("example.com.", dnsmessage.TypeA), recoveryQuestion("cloud-api.yandex.ru.", dnsmessage.TypeTXT), two, reply, {}} {
		b, err := m.Pack()
		if err != nil {
			t.Fatal(err)
		}
		if _, err = recoveryExchange(context.Background(), client, b); err == nil {
			t.Fatal("invalid question accepted")
		}
	}
}

func TestRecoveryRejectsBrokenReply(t *testing.T) {
	m := recoveryQuestion("cloud-api.yandex.ru.", dnsmessage.TypeAAAA)
	query, _ := m.Pack()
	m.Response = true
	reply, _ := m.Pack()
	wrong := bytes.Clone(reply)
	wrong[0] ^= 1
	other := recoveryQuestion("other.yandex.net.", dnsmessage.TypeAAAA)
	other.Response = true
	mismatch, _ := other.Pack()
	m.Truncated = true
	short, _ := m.Pack()
	for _, tc := range []struct {
		status int
		mime   string
		data   []byte
	}{
		{200, "text/plain", reply}, {302, "application/dns-message", reply}, {503, "application/dns-message", reply},
		{200, "application/dns-message", query}, {200, "application/dns-message", wrong}, {200, "application/dns-message", mismatch},
		{200, "application/dns-message", short}, {200, "application/dns-message", reply[:7]}, {200, "application/dns-message", append(reply, make([]byte, 8193)...)},
	} {
		client := &http.Client{Transport: testResolverTransport(func(r *http.Request) (*http.Response, error) {
			r.Body.Close()
			return &http.Response{StatusCode: tc.status, Header: http.Header{"Content-Type": {tc.mime}}, Body: io.NopCloser(bytes.NewReader(tc.data))}, nil
		})}
		if _, err := recoveryExchange(context.Background(), client, query); err == nil {
			t.Fatal("broken reply accepted")
		}
	}
}
