// Adapted from kulikov0/whitelist-bypass v0.5.3 (MIT). See LICENSE.upstream.
package common

const (
	UDPBufSize            = 4096
	RTPBufSize            = 65536
	Debug                 = false
	StatusConnecting      = "connecting"
	StatusTunnelConnected = "ready"
	StatusTunnelLost      = "lost"
	StatusReconnecting    = "reconnect"
)
