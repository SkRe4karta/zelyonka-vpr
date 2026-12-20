// Adapted from kulikov0/whitelist-bypass v0.5.3 (MIT). See LICENSE.upstream.
package pion

import (
	"github.com/pion/rtp"
	"github.com/pion/rtp/codecs"
	"github.com/pion/webrtc/v4"
	"time"
	"zelyonka.telemost/internal/common"
	"zelyonka.telemost/internal/tunnel/rtc"
)

func AddTunnelTracks(pc *webrtc.PeerConnection, logFn func(string, ...any), prefix string) *webrtc.TrackLocalStaticSample {
	sampleTrack, _ := webrtc.NewTrackLocalStaticSample(
		webrtc.RTPCodecCapability{MimeType: webrtc.MimeTypeVP8}, "video", "zelyonka",
	)
	audioTrack, _ := webrtc.NewTrackLocalStaticRTP(
		webrtc.RTPCodecCapability{MimeType: webrtc.MimeTypeOpus}, "audio", "zelyonka",
	)
	audioSender, audioErr := pc.AddTrack(audioTrack)
	videoSender, videoErr := pc.AddTrack(sampleTrack)
	logFn("%s: AddTrack audio: sender=%v err=%v", prefix, audioSender != nil, audioErr)
	logFn("%s: AddTrack video: sender=%v err=%v", prefix, videoSender != nil, videoErr)
	logFn("%s: senders count: %d", prefix, len(pc.GetSenders()))
	go rtc.DrainSenderRTCP(audioSender)
	go rtc.DrainSenderRTCP(videoSender)
	return sampleTrack
}

func ParseSDPType(t string) webrtc.SDPType {
	if t == "offer" {
		return webrtc.SDPTypeOffer
	}
	return webrtc.SDPTypeAnswer
}

func ReadTrack(track *webrtc.TrackRemote, handler func([]byte), logFn func(string, ...any), prefix string) {
	if track.Codec().MimeType != webrtc.MimeTypeVP8 {
		buf := make([]byte, common.UDPBufSize)
		for {
			if _, _, err := track.Read(buf); err != nil {
				return
			}
		}
	}

	var vp8Pkt codecs.VP8Packet
	var frameBuf []byte
	var lastSeq uint16
	var haveLastSeq bool
	frameValid := false
	recvCount := 0
	reorderer := rtc.NewRTPReorderer()
	buf := make([]byte, common.RTPBufSize)
	for {
		n, _, err := track.Read(buf)
		if err != nil {
			return
		}
		packet := &rtp.Packet{}
		if packet.Unmarshal(append([]byte(nil), buf[:n]...)) != nil {
			continue
		}
		for _, pkt := range reorderer.Push(packet, time.Now()) {
			if haveLastSeq && pkt.SequenceNumber != lastSeq+1 {
				logFn("rtp_gap")
				frameValid = false
				frameBuf = frameBuf[:0]
			}
			lastSeq = pkt.SequenceNumber
			haveLastSeq = true

			vp8Payload, err := vp8Pkt.Unmarshal(pkt.Payload)
			if err != nil {
				frameValid = false
				frameBuf = frameBuf[:0]
				continue
			}
			if vp8Pkt.S == 1 {
				frameBuf = frameBuf[:0]
				frameValid = true
			}
			if !frameValid {
				continue
			}
			if len(frameBuf)+len(vp8Payload) > 1024*1024 {
				frameValid = false
				frameBuf = nil
				continue
			}
			frameBuf = append(frameBuf, vp8Payload...)
			if !pkt.Marker {
				continue
			}
			recvCount++
			logFn("rtp_frame", len(frameBuf))
			if common.Debug && (recvCount <= 3 || recvCount%200 == 0) {
				logFn("%s: recv vp8 frame #%d %d bytes", prefix, recvCount, len(frameBuf))
			}
			if handler != nil {
				frame := make([]byte, len(frameBuf))
				copy(frame, frameBuf)
				handler(frame)
			}
			frameBuf = frameBuf[:0]
			frameValid = false
		}
	}
}
