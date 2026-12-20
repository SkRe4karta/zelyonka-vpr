// Adapted from kulikov0/whitelist-bypass v0.5.3 (MIT). See LICENSE.upstream.
package common

import (
	"time"

	"github.com/gorilla/websocket"
)

func CloseWS(ws *websocket.Conn) {
	if ws == nil {
		return
	}
	ws.WriteControl(websocket.CloseMessage,
		websocket.FormatCloseMessage(websocket.CloseNormalClosure, ""),
		time.Now().Add(time.Second))
	ws.Close()
}
