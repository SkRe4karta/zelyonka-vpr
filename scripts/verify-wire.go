// Standalone test helper. Build inside the pinned, patched Xray-core module.
// Both endpoints use only the upstream in-memory bind and TUN test doubles.
// No device files, operating-system network interfaces, sockets or DNS.
package main

import (
	"bytes"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/netip"
	"os"
	"strings"
	"time"

	ab "github.com/amnezia-vpn/amneziawg-go/v3/conn/bindtest"
	ad "github.com/amnezia-vpn/amneziawg-go/v3/device"
	at "github.com/amnezia-vpn/amneziawg-go/v3/tun/tuntest"
	"github.com/xtls/xray-core/infra/conf"
	wg "github.com/xtls/xray-core/proxy/wireguard"
	wb "golang.zx2c4.com/wireguard/conn/bindtest"
	wd "golang.zx2c4.com/wireguard/device"
	wt "golang.zx2c4.com/wireguard/tun/tuntest"
	"google.golang.org/protobuf/proto"
)

type input struct {
	Server string
	Client json.RawMessage
	Awg    bool
}
type virtualDevice interface {
	IpcSet(string) error
	Up() error
	Close()
}
type endpoint struct {
	dev     virtualDevice
	send    chan []byte
	receive chan []byte
}

func makePair(awg bool) (pair [2]endpoint) {
	if awg {
		binds := ab.NewChannelBinds()
		for i, b := range binds {
			t := at.NewChannelTUN()
			<-t.TUN().Events() // Configure before the first Up, as Xray does.
			pair[i] = endpoint{ad.NewDevice(t.TUN(), b, ad.NewLogger(ad.LogLevelSilent, "")), t.Outbound, t.Inbound}
		}
	} else {
		binds := wb.NewChannelBinds()
		for i, b := range binds {
			t := wt.NewChannelTUN()
			<-t.TUN().Events()
			pair[i] = endpoint{wd.NewDevice(t.TUN(), b, wd.NewLogger(wd.LogLevelSilent, "")), t.Outbound, t.Inbound}
		}
	}
	return pair
}

func serverSettings(in input) (string, error) {
	if in.Awg {
		return in.Server, nil
	}
	var out strings.Builder
	keys := map[string]string{"PrivateKey": "private_key", "PublicKey": "public_key", "PresharedKey": "preshared_key", "AllowedIPs": "allowed_ip", "ListenPort": "listen_port"}
	for _, line := range strings.Split(in.Server, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || line == "[Interface]" || line == "[Peer]" {
			continue
		}
		key, value, ok := strings.Cut(line, "=")
		attr := keys[strings.TrimSpace(key)]
		if !ok || attr == "" {
			return "", fmt.Errorf("unknown server field")
		}
		value = strings.TrimSpace(value)
		if strings.HasSuffix(attr, "_key") {
			data, err := base64.StdEncoding.DecodeString(value)
			if err != nil || len(data) != 32 {
				return "", fmt.Errorf("key format")
			}
			value = hex.EncodeToString(data)
		}
		fmt.Fprintf(&out, "%s=%s\n", attr, value)
	}
	return out.String(), nil
}

func clientSettings(in input) (string, error) {
	var parsed conf.WireGuardConfig
	if err := json.Unmarshal(in.Client, &parsed); err != nil {
		return "", err
	}
	parsed.IsClient = true
	message, err := parsed.Build()
	if err != nil {
		return "", err
	}
	// Check that the added AWG fields survive Xray's protobuf boundary.
	data, err := proto.Marshal(message)
	if err != nil {
		return "", err
	}
	var client wg.DeviceConfig
	if err = proto.Unmarshal(data, &client); err != nil {
		return "", err
	}
	if len(client.Peers) != 1 || len(client.Amnezia) != len(parsed.Amnezia) || in.Awg != (len(client.Amnezia) > 0) {
		return "", fmt.Errorf("incomplete settings")
	}
	peer := client.Peers[0]
	var out strings.Builder
	fmt.Fprintf(&out, "private_key=%s\n", client.SecretKey)
	for _, item := range client.Amnezia {
		fmt.Fprintln(&out, item)
	}
	fmt.Fprintf(&out, "public_key=%s\n", peer.PublicKey)
	if peer.PreSharedKey != "" {
		fmt.Fprintf(&out, "preshared_key=%s\n", peer.PreSharedKey)
	}
	// Port 1 identifies the first virtual endpoint in bindtest.
	fmt.Fprintln(&out, "endpoint=127.0.0.1:1")
	for _, allowed := range peer.AllowedIps {
		fmt.Fprintf(&out, "allowed_ip=%s\n", allowed)
	}
	if peer.KeepAlive != "" {
		fmt.Fprintf(&out, "persistent_keepalive_interval=%s\n", peer.KeepAlive)
	}
	return out.String(), nil
}

func check() int {
	var in input
	if json.NewDecoder(io.LimitReader(os.Stdin, 1048576)).Decode(&in) != nil {
		return 2
	}
	client, err := clientSettings(in)
	if err != nil {
		return 3
	}
	server, err := serverSettings(in)
	if err != nil {
		return 4
	}
	p := makePair(in.Awg)
	defer p[0].dev.Close()
	defer p[1].dev.Close()
	if err = p[1].dev.IpcSet(server); err != nil {
		return 5
	}
	if err = p[0].dev.IpcSet(client); err != nil {
		return 6
	}
	if p[1].dev.Up() != nil || p[0].dev.Up() != nil {
		return 7
	}
	addresses := [2]netip.Addr{netip.MustParseAddr("10.77.0.2"), netip.MustParseAddr("10.77.0.1")}
	for n, src := range []int{0, 1, 0, 1} {
		msg := wt.Ping(addresses[1-src], addresses[src])
		expected := bytes.Clone(msg)
		select {
		case p[src].send <- msg:
		case <-time.After(2 * time.Second):
			return 8
		}
		select {
		case got := <-p[1-src].receive:
			if !bytes.Equal(got, expected) {
				return 9
			}
		case <-time.After(7 * time.Second):
			return 10 + n
		}
	}
	return 0
}

func main() {
	// Exit codes identify the stage. Never print an upstream error or a key.
	os.Exit(check())
}
