// Adapted from kulikov0/whitelist-bypass v0.5.3 (MIT). See LICENSE.upstream.
package tunnel

type DataTunnel interface {
	SendData(data []byte)
	SetOnData(fn func([]byte))
	SetOnClose(fn func())
	Reconfigure(fps, batch int)
}
