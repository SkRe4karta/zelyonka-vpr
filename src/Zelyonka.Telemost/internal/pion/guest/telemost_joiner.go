// Adapted from kulikov0/whitelist-bypass v0.5.3 (MIT). See LICENSE.upstream.
package joiner

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"zelyonka.telemost/internal/common"
	tmapi "zelyonka.telemost/internal/telemost"
	"zelyonka.telemost/internal/tunnel"
	"zelyonka.telemost/internal/tunnel/rtc"

	"github.com/google/uuid"
	"github.com/gorilla/websocket"
	"github.com/pion/webrtc/v4"
)

const (
	TmAPIBase    = tmapi.APIBase
	TmOrigin     = tmapi.Origin
	TmPingPeriod = 5 * time.Second
)

type TelemostHeadlessJoiner struct {
	logFn       func(string, ...any)
	Secret      []byte
	OnConnected func(tunnel.DataTunnel)
	ControlDial func(context.Context, string, string) (net.Conn, error)
	ResolveFn   ResolveFunc
	Status      StatusEmitter
	PCConfig    PeerConnectionConfigurer
	AddTracks   AddTunnelTracksFunc
	ReadTrackFn ReadTrackFunc

	joinLink    string
	displayName string

	ws   *websocket.Conn
	wsMu sync.Mutex

	subPC        *webrtc.PeerConnection
	subSeq       atomic.Int32
	subRemoteSet bool
	subPending   []webrtc.ICECandidateInit

	pubPC        *webrtc.PeerConnection
	pubSeq       int
	pubRemoteSet bool
	pubPending   []webrtc.ICECandidateInit

	sampleTrack *webrtc.TrackLocalStaticSample
	vp8tunnel   *rtc.VP8DataTunnel
	obf         *tunnel.TunnelObfuscator
	vp8FPS      int
	vp8Batch    int

	keyframeRequests *tmapi.KeyframeRequestInterceptor

	httpClient *http.Client
	instanceID string

	peerID              string
	roomID              string
	credentials         string
	serviceName         string
	mediaURL            string
	iceServers          []webrtc.ICEServer
	stateCheckIntervalS int

	closed      atomic.Bool
	mediaMu     sync.Mutex
	receiveMu   sync.Mutex
	setSlotsKey int
	slotsMu     sync.Mutex

	initBundleSent bool
	boundPeers     map[string]bool
	unboundPeers   map[string]bool
	boundMu        sync.Mutex
}

func NewTelemostHeadlessJoiner(logFn func(string, ...any), resolveFn ResolveFunc, status StatusEmitter, pcConfig PeerConnectionConfigurer, addTracks AddTunnelTracksFunc, readTrackFn ReadTrackFunc) *TelemostHeadlessJoiner {
	return &TelemostHeadlessJoiner{
		logFn:       logFn,
		ResolveFn:   resolveFn,
		Status:      status,
		PCConfig:    pcConfig,
		AddTracks:   addTracks,
		ReadTrackFn: readTrackFn,
		instanceID:  uuid.New().String(),
	}
}

func (j *TelemostHeadlessJoiner) Run(roomID, name string, fps, batch int) {
	j.joinLink = TmOrigin + "/j/" + roomID
	j.displayName = name
	obf, err := tunnel.NewTunnelObfuscator(j.Secret)
	if err != nil {
		j.logFn("telemost-joiner: obfuscator init failed: %v", err)
		j.Status.EmitStatusError("obfuscator init: " + err.Error())
		return
	}
	j.obf = obf
	j.vp8FPS, j.vp8Batch = fps, batch
	j.Status.EmitStatus(common.StatusConnecting)
	if err := j.runOnce(); err != nil {
		j.Status.EmitStatusError(err.Error())
		return
	}

	j.Status.EmitStatus(common.StatusTunnelLost)
}

func (j *TelemostHeadlessJoiner) runOnce() error {
	if err := j.getConnection(); err != nil {
		return err
	}
	j.connectAndRun()
	return nil
}

func (j *TelemostHeadlessJoiner) makeHTTPClient() *http.Client {
	return &http.Client{Timeout: 15 * time.Second, Transport: &http.Transport{
		DialContext: j.ControlDial, TLSHandshakeTimeout: 10 * time.Second, MaxIdleConnsPerHost: 2,
	}, CheckRedirect: func(req *http.Request, via []*http.Request) error { return http.ErrUseLastResponse }}
}

func (j *TelemostHeadlessJoiner) apiClient() *tmapi.Client {
	if j.httpClient == nil {
		j.httpClient = j.makeHTTPClient()
	}
	return &tmapi.Client{HTTP: j.httpClient, InstanceID: j.instanceID}
}

func (j *TelemostHeadlessJoiner) tmRequest(method, path string) ([]byte, int, error) {
	return j.apiClient().Do(method, path, nil)
}

func (j *TelemostHeadlessJoiner) requestStates() error {
	err := j.apiClient().RequestStates(j.joinLink, j.peerID)
	if err == nil {
		j.logFn("guest state confirmed")
	} else {
		var dns *net.DNSError
		if errors.As(err, &dns) {
			j.logFn("guest state dns failed")
		} else {
			j.logFn("guest state failed")
		}
	}
	return err
}

func (j *TelemostHeadlessJoiner) getConnection() error {
	confURL := url.QueryEscape(j.joinLink)
	name := url.QueryEscape(j.displayName)
	if name == "" {
		name = "Joiner"
	}
	connPath := "/conferences/" + confURL + "/connection?next_gen_media_platform_allowed=true&display_name=" + name + "&waiting_room_supported=true"

	responseBody, status, err := j.tmRequest("GET", connPath)
	if err != nil {
		return fmt.Errorf("get connection: %w", err)
	}
	if status != 200 {
		return fmt.Errorf("get connection: status %d", status)
	}

	var initial struct {
		ConnectionType string `json:"connection_type"`
		ClientConfig   struct {
			CheckInterval int `json:"conference_check_access_interval_ms"`
		} `json:"client_configuration"`
	}
	json.Unmarshal(responseBody, &initial)

	if initial.ConnectionType == "WAITING_ROOM" {
		interval := initial.ClientConfig.CheckInterval
		if interval < 1000 || interval > 30000 {
			interval = 3000
		}
		checkPath := "/conferences/" + confURL + "/waiting-rooms/check-access"
		j.logFn("telemost-joiner: in waiting room, polling check-access every %dms...", interval)
		deadline := time.Now().Add(60 * time.Second)
		for {
			if time.Now().After(deadline) {
				return fmt.Errorf("waiting room timeout")
			}
			time.Sleep(time.Duration(interval) * time.Millisecond)
			checkBody, checkStatus, checkErr := j.tmRequest("GET", checkPath)
			if checkErr != nil {
				return fmt.Errorf("waiting room check-access: %w", checkErr)
			}
			if checkStatus != 200 {
				return fmt.Errorf("waiting room check-access: status %d", checkStatus)
			}
			var check struct {
				Admitted bool `json:"admitted"`
			}
			json.Unmarshal(checkBody, &check)
			if check.Admitted {
				j.logFn("telemost-joiner: admitted!")
				break
			}
		}
		responseBody, status, err = j.tmRequest("GET", connPath)
		if err != nil {
			return fmt.Errorf("post-admit connection: %w", err)
		}
		if status != 200 {
			return fmt.Errorf("post-admit connection: status %d", status)
		}
	}

	var conn struct {
		PeerID       string `json:"peer_id"`
		RoomID       string `json:"room_id"`
		Credentials  string `json:"credentials"`
		ClientConfig struct {
			MediaServerURL         string          `json:"media_server_url"`
			ServiceName            string          `json:"service_name"`
			ICEServers             json.RawMessage `json:"ice_servers"`
			StateCheckIntervalSecs int             `json:"state_check_interval_seconds"`
		} `json:"client_configuration"`
	}
	if err := json.Unmarshal(responseBody, &conn); err != nil || conn.ClientConfig.MediaServerURL == "" || conn.PeerID == "" || conn.RoomID == "" || conn.Credentials == "" {
		return fmt.Errorf("incomplete meeting response")
	}

	j.peerID = conn.PeerID
	j.roomID = conn.RoomID
	j.credentials = conn.Credentials
	j.mediaURL = conn.ClientConfig.MediaServerURL
	j.serviceName = conn.ClientConfig.ServiceName
	j.stateCheckIntervalS = conn.ClientConfig.StateCheckIntervalSecs

	var rawIce []struct {
		URLs       []string `json:"urls"`
		Username   string   `json:"username"`
		Credential string   `json:"credential"`
	}
	json.Unmarshal(conn.ClientConfig.ICEServers, &rawIce)
	for _, s := range rawIce {
		ice := webrtc.ICEServer{URLs: s.URLs}
		if s.Username != "" {
			ice.Username = s.Username
			ice.Credential = s.Credential
		}
		j.iceServers = append(j.iceServers, ice)
	}

	j.logFn("api_ready")
	return nil
}

func (j *TelemostHeadlessJoiner) wsSend(msg interface{}) {
	j.wsMu.Lock()
	defer j.wsMu.Unlock()
	if j.ws != nil {
		j.ws.SetWriteDeadline(time.Now().Add(8 * time.Second))
		if err := j.ws.WriteJSON(msg); err != nil {
			j.logFn("guest control write failed")
			j.ws.Close()
		}
	}
}

func (j *TelemostHeadlessJoiner) ack(uid string) {
	if uid == "" {
		return
	}
	j.wsSend(map[string]interface{}{
		"uid": uid,
		"ack": map[string]interface{}{
			"status": map[string]interface{}{"code": "OK", "description": ""},
		},
	})
}

func (j *TelemostHeadlessJoiner) sendHello() {
	j.wsSend(map[string]interface{}{
		"uid": uuid.New().String(),
		"hello": map[string]interface{}{
			"participantMeta":       map[string]interface{}{"name": j.displayName, "role": "SPEAKER", "description": "", "sendAudio": false, "sendVideo": true},
			"participantAttributes": map[string]interface{}{"name": j.displayName, "role": "SPEAKER", "description": ""},
			"sendAudio":             false, "sendVideo": true, "sendSharing": false,
			"participantId": j.peerID, "roomId": j.roomID,
			"serviceName": j.serviceName, "credentials": j.credentials,
			"capabilitiesOffer":   tmapi.CapabilitiesOffer,
			"sdkInfo":             map[string]interface{}{"implementation": "zelenoglasska", "version": "0.1.0", "userAgent": "zelenoglasska/0.1", "hwConcurrency": 8},
			"sdkInitializationId": uuid.New().String(),
			"disablePublisher":    false, "disableSubscriber": false, "disableSubscriberAudio": false,
		},
	})
	j.logFn("telemost-joiner: -> hello")
}

func (j *TelemostHeadlessJoiner) sendICE(cand *webrtc.ICECandidate, target string, pcSeq int) {
	candidate := cand.ToJSON()
	if candidate.SDPMid == nil || candidate.SDPMLineIndex == nil {
		return
	}
	j.wsSend(map[string]interface{}{
		"uid": uuid.New().String(),
		"webrtcIceCandidate": map[string]interface{}{
			"candidate": candidate.Candidate, "sdpMid": *candidate.SDPMid,
			"sdpMlineIndex": *candidate.SDPMLineIndex, "target": target, "pcSeq": pcSeq,
		},
	})
}

func (j *TelemostHeadlessJoiner) initPC() {
	config := webrtc.Configuration{ICEServers: j.iceServers}

	newAPI := func(keyframeRequests *tmapi.KeyframeRequestInterceptor) (*webrtc.API, error) {
		return tmapi.NewAPI(func(settingEngine *webrtc.SettingEngine) {
			settingEngine.DetachDataChannels()
			if j.PCConfig != nil {
				j.PCConfig.ConfigureSettingEngine(settingEngine)
			}
		}, keyframeRequests)
	}

	subAPI, err := newAPI(nil)
	if err != nil {
		j.logFn("telemost-joiner: ERROR: create subscriber webrtc API: %v", err)
		return
	}

	subPC, err := subAPI.NewPeerConnection(config)
	if err != nil {
		j.logFn("telemost-joiner: ERROR: create sub PC: %v", err)
		return
	}
	j.subPC = subPC

	subPC.OnICECandidate(func(cand *webrtc.ICECandidate) {
		if cand != nil {
			j.sendICE(cand, "SUBSCRIBER", int(j.subSeq.Load()))
		}
	})

	subPC.OnConnectionStateChange(func(state webrtc.PeerConnectionState) {
		j.logFn("telemost-joiner: sub PC state: %s", state.String())
		if state == webrtc.PeerConnectionStateFailed && !j.closed.Load() {
			j.logFn("telemost-joiner: ERROR: subscriber connection failed")
			j.Status.EmitStatusError("subscriber connection failed")
			go j.forceReconnect("subscriber connection failed")
		}
	})

	subPC.OnTrack(func(track *webrtc.TrackRemote, receiver *webrtc.RTPReceiver) {
		j.logFn("telemost-joiner: sub remote track: %s", track.Codec().MimeType)
		go j.ReadTrackFn(track, func(frame []byte) {
			j.receiveMu.Lock()
			defer j.receiveMu.Unlock()
			j.mediaMu.Lock()
			track := j.vp8tunnel
			j.mediaMu.Unlock()
			if track != nil {
				track.HandleFrame(frame)
			}
		}, j.logFn, "telemost-joiner")
	})

	keyframeRequests := tmapi.NewKeyframeRequestInterceptor()
	j.keyframeRequests = keyframeRequests
	pubAPI, err := newAPI(keyframeRequests)
	if err != nil {
		j.logFn("telemost-joiner: ERROR: create publisher webrtc API: %v", err)
		return
	}

	pubPC, err := pubAPI.NewPeerConnection(config)
	if err != nil {
		j.logFn("telemost-joiner: ERROR: create pub PC: %v", err)
		return
	}
	j.pubPC = pubPC
	j.pubSeq = 1

	j.sampleTrack = j.AddTracks(pubPC, j.logFn, "telemost-joiner [pub]")

	pubPC.OnICECandidate(func(cand *webrtc.ICECandidate) {
		if cand != nil {
			j.sendICE(cand, "PUBLISHER", j.pubSeq)
		}
	})

	pubPC.OnConnectionStateChange(func(state webrtc.PeerConnectionState) {
		j.logFn("telemost-joiner: pub PC state: %s", state.String())
		if state == webrtc.PeerConnectionStateFailed && !j.closed.Load() {
			j.logFn("telemost-joiner: ERROR: publisher connection failed")
			j.Status.EmitStatusError("publisher connection failed")
			go j.forceReconnect("publisher connection failed")
		}
		j.mediaMu.Lock()
		defer j.mediaMu.Unlock()
		if state == webrtc.PeerConnectionStateConnected && j.vp8tunnel == nil && !j.closed.Load() {

			j.Status.EmitStatus(common.StatusTunnelConnected)
			j.vp8tunnel = rtc.NewVP8DataTunnel(j.sampleTrack, j.obf, j.logFn)
			j.vp8tunnel.SetKeyframeOnRequest()
			keyframeRequests.SetHandler(j.vp8tunnel.RequestKeyframe)
			vp8tun := j.vp8tunnel
			vp8tun.Start(j.vp8FPS, j.vp8Batch)
			var active tunnel.DataTunnel = vp8tun
			if j.OnConnected != nil {
				j.OnConnected(active)
			}
		}
	})

	j.logFn("telemost-joiner: sub+pub PCs created with %d ICE servers", len(j.iceServers))
}

func (j *TelemostHeadlessJoiner) sendPubOffer() {
	if j.pubPC == nil {
		return
	}

	offer, err := j.pubPC.CreateOffer(nil)
	if err != nil {
		j.logFn("telemost-joiner: pub offer failed: %v", err)
		return
	}
	if err := j.pubPC.SetLocalDescription(offer); err != nil {
		j.logFn("telemost-joiner: set pub local desc: %v", err)
		return
	}
	offer.SDP = tmapi.MungeSDPAddVideoContent(offer.SDP)

	audioMid, videoMid := TmParseMids(offer.SDP)
	j.logFn("telemost-joiner: -> publisherSdpOffer pcSeq=%d audioMid=%s videoMid=%s", j.pubSeq, audioMid, videoMid)

	var tracks []map[string]interface{}
	if audioMid != "" {
		tracks = append(tracks, map[string]interface{}{"mid": audioMid, "transceiverMid": audioMid, "kind": "AUDIO", "priority": 0, "label": "", "codecs": map[string]interface{}{}, "groupId": 1, "description": ""})
	}
	if videoMid != "" {
		tracks = append(tracks, map[string]interface{}{"mid": videoMid, "transceiverMid": videoMid, "kind": "VIDEO", "priority": 0, "label": "", "codecs": map[string]interface{}{}, "groupId": 2, "description": ""})
	}
	j.wsSend(map[string]interface{}{
		"uid":               uuid.New().String(),
		"publisherSdpOffer": map[string]interface{}{"pcSeq": j.pubSeq, "sdp": offer.SDP, "tracks": tracks},
	})
}

func (j *TelemostHeadlessJoiner) handlePubAnswer(sdp string) {
	if j.pubPC == nil {
		return
	}

	err := j.pubPC.SetRemoteDescription(webrtc.SessionDescription{
		Type: webrtc.SDPTypeAnswer,
		SDP:  sdp,
	})
	if err != nil {
		j.logFn("telemost-joiner: set pub remote desc: %v", err)
		return
	}
	j.pubRemoteSet = true
	for _, candidate := range j.pubPending {
		j.pubPC.AddICECandidate(candidate)
	}
	j.pubPending = nil
	j.sendInitBundle()
}

func (j *TelemostHeadlessJoiner) sendInitBundle() {
	if j.initBundleSent {
		return
	}
	j.initBundleSent = true
	j.logFn("telemost-joiner: -> sdkCodecsInfo + updatePublisherTrackDescription")
	j.wsSend(tmapi.SdkCodecsInfoMessage())
	j.wsSend(tmapi.UpdatePublisherTrackDescriptionMessage(j.pubPC, "Microphone", "MacBook Pro Camera (0000:0001)"))
	j.sendStartupSlotsRamp()
}

func (j *TelemostHeadlessJoiner) nextSlotsKey() int {
	j.slotsMu.Lock()
	defer j.slotsMu.Unlock()
	j.setSlotsKey++
	return j.setSlotsKey
}

func (j *TelemostHeadlessJoiner) requestVideoSlots() {
	key := j.nextSlotsKey()
	j.logFn("telemost-joiner: -> setSlots key=%d", key)
	j.wsSend(tmapi.SetSlotsMessage(key))
}

func (j *TelemostHeadlessJoiner) forceReconnect(reason string) {
	j.wsMu.Lock()
	ws := j.ws
	j.wsMu.Unlock()
	common.CloseWS(ws)
}

func (j *TelemostHeadlessJoiner) sendStartupSlotsRamp() {
	for i := 0; i < 4; i++ {
		key := j.nextSlotsKey()
		j.logFn("telemost-joiner: -> setSlots key=%d (startup %d/4)", key, i+1)
		j.wsSend(tmapi.StartupSetSlotsMessage(i, key))
	}
}

func (j *TelemostHeadlessJoiner) handleSubOffer(sdp string, pcSeq int) {
	j.subSeq.Store(int32(pcSeq))

	if j.subPC == nil {
		j.logFn("telemost-joiner: sub PC not ready for offer")
		return
	}

	err := j.subPC.SetRemoteDescription(webrtc.SessionDescription{
		Type: webrtc.SDPTypeOffer,
		SDP:  sdp,
	})
	if err != nil {
		j.logFn("telemost-joiner: set sub remote desc: %v", err)
		return
	}
	j.subRemoteSet = true

	for _, candidate := range j.subPending {
		j.subPC.AddICECandidate(candidate)
	}
	j.subPending = nil

	answer, err := j.subPC.CreateAnswer(nil)
	if err != nil {
		j.logFn("telemost-joiner: create sub answer: %v", err)
		return
	}
	j.subPC.SetLocalDescription(answer)

	j.logFn("telemost-joiner: -> subscriberSdpAnswer pcSeq=%d", pcSeq)
	j.wsSend(map[string]interface{}{
		"uid":                 uuid.New().String(),
		"subscriberSdpAnswer": map[string]interface{}{"sdp": answer.SDP, "pcSeq": pcSeq},
	})

	j.sendPubOffer()
}

func (j *TelemostHeadlessJoiner) handleMessage(raw []byte) {
	var msg map[string]interface{}
	if err := json.Unmarshal(raw, &msg); err != nil {
		return
	}
	uid, _ := msg["uid"].(string)

	if _, ok := msg["serverHello"]; ok {
		j.logFn("telemost-joiner: <- serverHello")
		if sh, ok := msg["serverHello"].(map[string]interface{}); ok {
			j.parseICEServersFromHello(sh)
		}
		j.ack(uid)
		if j.subPC == nil && j.pubPC == nil {
			j.initPC()
		}
		return
	}

	if so, ok := msg["subscriberSdpOffer"]; ok {
		soMap, _ := so.(map[string]interface{})
		sdp, _ := soMap["sdp"].(string)
		pcSeq, _ := soMap["pcSeq"].(float64)
		j.logFn("telemost-joiner: <- subscriberSdpOffer pcSeq=%d len=%d", int(pcSeq), len(sdp))
		j.ack(uid)
		j.handleSubOffer(sdp, int(pcSeq))
		return
	}

	if pa, ok := msg["publisherSdpAnswer"]; ok {
		paMap, _ := pa.(map[string]interface{})
		sdp, _ := paMap["sdp"].(string)
		j.logFn("telemost-joiner: <- publisherSdpAnswer %d bytes", len(sdp))
		j.handlePubAnswer(sdp)
		return
	}

	if ic, ok := msg["webrtcIceCandidate"]; ok {
		icMap, _ := ic.(map[string]interface{})
		candidate, _ := icMap["candidate"].(string)
		sdpMid, _ := icMap["sdpMid"].(string)
		target, _ := icMap["target"].(string)
		sdpIdx, _ := icMap["sdpMlineIndex"].(float64)
		idx := uint16(sdpIdx)
		cand := webrtc.ICECandidateInit{Candidate: candidate, SDPMid: &sdpMid, SDPMLineIndex: &idx}

		if target == "SUBSCRIBER" {
			if j.subPC != nil && j.subRemoteSet {
				j.subPC.AddICECandidate(cand)
			} else {
				if len(j.subPending) >= 512 {
					return
				}
				j.subPending = append(j.subPending, cand)
			}
		} else if target == "PUBLISHER" {
			if j.pubPC != nil && j.pubRemoteSet {
				j.pubPC.AddICECandidate(cand)
			} else {
				if len(j.pubPending) >= 512 {
					return
				}
				j.pubPending = append(j.pubPending, cand)
			}
		}
		j.ack(uid)
		return
	}

	if ackData, ok := msg["ack"]; ok {
		if ackMap, ok := ackData.(map[string]interface{}); ok {
			if status, ok := ackMap["status"].(map[string]interface{}); ok {
				if code, _ := status["code"].(string); code != "OK" {
					desc, _ := status["description"].(string)
					j.logFn("telemost-joiner: ack error: %s %s", code, desc)
				}
			}
		}
		return
	}

	if ud, ok := msg["upsertDescription"]; ok {
		udMap, _ := ud.(map[string]interface{})
		if descs, ok := udMap["description"].([]interface{}); ok {
			for _, d := range descs {
				dm, _ := d.(map[string]interface{})
				pid, _ := dm["id"].(string)
				if pid != "" && pid != j.peerID {
					participantName := ""
					if meta, ok := dm["meta"].(map[string]interface{}); ok {
						participantName, _ = meta["name"].(string)
					}
					j.logFn("telemost-joiner: participant: %s (%s)", participantName, pid)
				}
			}
		}
		j.ack(uid)
		return
	}

	if ud, ok := msg["updateDescription"]; ok {
		if common.Debug {
			j.logFn("telemost-joiner: <- updateDescription %s", tmapi.BriefJSON(ud))
		}
		j.ack(uid)
		return
	}

	if _, ok := msg["removeDescription"]; ok {
		j.logFn("telemost-joiner: participant left")
		j.ack(uid)
		return
	}

	if sc, ok := msg["slotsConfig"]; ok {
		if common.Debug {
			j.logFn("telemost-joiner: <- slotsConfig %s", tmapi.BriefJSON(sc))
		}
		needRebind := false
		presentPids := make(map[string]bool)
		for _, ev := range tmapi.SlotsConfigBindings(sc) {
			fullPid := ev.ParticipantID
			if fullPid != "" {
				presentPids[fullPid] = true
			}
			pid := fullPid
			if len(pid) > 8 {
				pid = pid[:8]
			}
			if ev.Reason == "NO_LIMITATION" && ev.Mid != "" {
				j.logFn("telemost-joiner: [bind] BOUND slot=%d pid=%s mid=%s", ev.Slot, pid, ev.Mid)
				j.boundMu.Lock()
				if j.boundPeers == nil {
					j.boundPeers = make(map[string]bool)
				}
				newlyBound := !j.boundPeers[fullPid]
				j.boundPeers[fullPid] = true
				delete(j.unboundPeers, fullPid)
				j.boundMu.Unlock()
				if newlyBound && j.keyframeRequests != nil {
					j.keyframeRequests.RequestKeyframe()
				}
			} else if fullPid != "" {
				j.boundMu.Lock()
				wasBound := j.boundPeers[fullPid]
				if wasBound {
					if j.unboundPeers == nil {
						j.unboundPeers = make(map[string]bool)
					}
					j.unboundPeers[fullPid] = true
					delete(j.boundPeers, fullPid)
				}
				j.boundMu.Unlock()
				if wasBound {
					j.logFn("telemost-joiner: [bind] KILL slot=%d pid=%s reason=%s - rebinding", ev.Slot, pid, ev.Reason)
					needRebind = true
				} else {
					j.logFn("telemost-joiner: [bind] UNBOUND slot=%d pid=%s reason=%s mid=%q", ev.Slot, pid, ev.Reason, ev.Mid)
				}
			}
		}
		j.boundMu.Lock()
		for boundPid := range j.boundPeers {
			if !presentPids[boundPid] {
				short := boundPid
				if len(short) > 8 {
					short = short[:8]
				}
				j.logFn("telemost-joiner: [bind] VANISHED pid=%s - rebinding", short)
				delete(j.boundPeers, boundPid)
				needRebind = true
			}
		}
		j.boundMu.Unlock()
		if needRebind {
			j.logFn("telemost-joiner: slot kill/vanish observed - ignoring (tunnel data path is independent of slot binding)")
		}
		j.ack(uid)
		return
	}

	for k, v := range msg {
		if k == "uid" || k == "ack" {
			continue
		}
		if common.Debug {
			j.logFn("telemost-joiner: <- %s (unhandled) %s", k, tmapi.BriefJSON(v))
		}
		break
	}

	if uid != "" {
		j.ack(uid)
	}
}

func (j *TelemostHeadlessJoiner) parseICEServersFromHello(sh map[string]interface{}) {
	rtcCfg, ok := sh["rtcConfiguration"].(map[string]interface{})
	if !ok {
		return
	}
	servers, ok := rtcCfg["iceServers"].([]interface{})
	if !ok {
		return
	}
	var iceServers []webrtc.ICEServer
	for _, s := range servers {
		sm, _ := s.(map[string]interface{})
		var urls []string
		if u, ok := sm["urls"].([]interface{}); ok {
			for _, v := range u {
				if vs, ok := v.(string); ok {
					urls = append(urls, vs)
				}
			}
		}
		ice := webrtc.ICEServer{URLs: common.ResolveICEHosts(urls, j.ResolveFn, j.logFn, "telemost-joiner")}
		if u, ok := sm["username"].(string); ok && u != "" {
			ice.Username = u
			ice.Credential, _ = sm["credential"].(string)
		}
		iceServers = append(iceServers, ice)
	}
	j.iceServers = iceServers
	for i, s := range iceServers {
		j.logFn("telemost-joiner: ICE server %d: urls=%v", i, s.URLs)
	}
	j.logFn("telemost-joiner: %d ICE servers from serverHello", len(iceServers))
}

// Never report the close reason (which may include untrusted room metadata),
// URL, raw error, local or remote addresses.
func controlEnd(err error) string {
	var closeErr *websocket.CloseError
	var op net.Error
	var errno syscall.Errno
	if runtime.GOOS == "windows" && errors.As(err, &errno) {
		// Native Winsock / overlapped I/O error values differ from the
		// platform-independent ECONNRESET and ECONNABORTED constants.
		switch errno {
		case 64, 10054:
			return "guest control reset"
		case 1236, 10053:
			return "guest control aborted"
		case 121, 10060:
			return "guest control timeout"
		}
	}
	switch {
	case errors.As(err, &closeErr):
		switch closeErr.Code {
		case websocket.ClosePolicyViolation:
			return "guest admission refused"
		case websocket.CloseNormalClosure, websocket.CloseGoingAway:
			return "guest control remote closed"
		case websocket.CloseAbnormalClosure:
			return "guest control unexpected eof"
		default:
			return "guest control remote error"
		}
	case errors.Is(err, syscall.ECONNRESET), errors.Is(err, syscall.ECONNABORTED):
		return "guest control reset"
	case errors.As(err, &op) && op.Timeout():
		return "guest control timeout"
	default:
		return "guest control read failed"
	}
}

func handshakeFailure(response *http.Response, err error) string {
	var certificate *tls.CertificateVerificationError
	if errors.As(err, &certificate) {
		return "certificate error"
	}
	if response != nil {
		switch response.StatusCode {
		case http.StatusUnauthorized, http.StatusForbidden, http.StatusNotFound:
			return "status 403"
		}
	}
	return "ws connect failed"
}

func (j *TelemostHeadlessJoiner) connectAndRun() {
	parsed, err := url.Parse(j.mediaURL)
	if err != nil {
		j.logFn("media_error")
		j.Status.EmitStatusError("bad media URL")
		return
	}

	h := strings.ToLower(parsed.Hostname())
	if parsed.Scheme != "wss" || parsed.User != nil || !(strings.HasSuffix(h, ".yandex.ru") || strings.HasSuffix(h, ".yandex.net") || strings.HasSuffix(h, ".yandex.com") || strings.HasSuffix(h, ".yandexcloud.net")) {
		j.Status.EmitStatusError("media host")
		return
	}
	wsHeader := http.Header{}
	wsHeader.Set("Origin", TmOrigin)
	wsHeader.Set("User-Agent", "zelenoglasska/0.1")
	dialer := websocket.Dialer{HandshakeTimeout: 12 * time.Second, ReadBufferSize: 65536, WriteBufferSize: 65536, NetDialContext: j.ControlDial}
	ws, response, err := dialer.Dial(j.mediaURL, wsHeader)
	if err != nil {
		problem := handshakeFailure(response, err)
		if response != nil && response.Body != nil {
			response.Body.Close()
		}
		if problem == "ws connect failed" {
			j.logFn("socket_error")
		}
		j.Status.EmitStatusError(problem)
		return
	}
	j.wsMu.Lock()
	ws.SetReadLimit(2 << 20)
	j.ws = ws
	j.wsMu.Unlock()
	j.logFn("telemost-joiner: ws connected")

	j.sendHello()

	stopPing := make(chan struct{})
	go func() {
		ticker := time.NewTicker(TmPingPeriod)
		defer ticker.Stop()
		for {
			select {
			case <-stopPing:
				return
			case <-ticker.C:
				j.wsSend(map[string]interface{}{"uid": uuid.New().String(), "ping": map[string]interface{}{}})
			}
		}
	}()

	stopStateKeepalive := make(chan struct{})
	go func() {
		interval := j.stateCheckIntervalS
		if interval < 1 || interval > 3600 {
			interval = 30
		}
		if err := j.requestStates(); err != nil {
			j.logFn("telemost-joiner: initial request-states: %v", err)
		}
		ticker := time.NewTicker(time.Duration(interval) * time.Second)
		defer ticker.Stop()
		for {
			select {
			case <-stopStateKeepalive:
				return
			case <-ticker.C:
				if err := j.requestStates(); err != nil {
					j.logFn("telemost-joiner: request-states: %v", err)
				}
			}
		}
	}()

	for {
		ws.SetReadDeadline(time.Now().Add(90 * time.Second))
		_, raw, err := ws.ReadMessage()
		if err != nil {
			reason := controlEnd(err)
			if reason == "guest admission refused" {
				j.Status.EmitStatusError("status 403")
			} else {
				j.logFn(reason)
			}
			break
		}
		j.handleMessage(raw)
	}

	j.closed.Store(true)
	ws.Close()
	close(stopPing)
	close(stopStateKeepalive)
	j.mediaMu.Lock()
	if j.vp8tunnel != nil {
		j.vp8tunnel.Stop()
	}
	j.mediaMu.Unlock()
	if j.subPC != nil {
		j.subPC.Close()
	}
	if j.pubPC != nil {
		j.pubPC.Close()
	}
	j.logFn("telemost-joiner: disconnected")
}
