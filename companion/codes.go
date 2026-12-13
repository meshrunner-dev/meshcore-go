// Package companion implements the wire formats spoken between a MeshCore
// companion device and its controlling application.
//
// It contains stateless codecs only. Device state, contacts, channels,
// mailboxes and radio policy belong to the application hosting a virtual or
// physical companion.
package companion

import (
	"fmt"

	meshcore "meshrunner.dev/pkg/meshcore"
)

// MaxPayload is the largest command, response or push frame accepted by the
// reference companion interfaces.
const MaxPayload = 176

// MaxRawLogPayload is the largest PushLogRXData frame: code, SNR, RSSI and a
// whole packet. It exceeds the reference, whose MAX_FRAME_SIZE
// (src/helpers/BaseSerialInterface.h) caps every frame at MaxPayload, so
// that logRxRaw (examples/companion_radio/MyMesh.cpp) logs no packet over
// 173 bytes. The framing's 16-bit length carries a whole one.
const MaxRawLogPayload = 3 + meshcore.MaxTransUnit

// payloadLimit is the frame ceiling for a payload led by code travelling in
// direction.
func payloadLimit(direction Direction, code byte) int {
	if direction == ToApplication && code == byte(PushLogRXData) {
		return MaxRawLogPayload
	}
	return MaxPayload
}

// CommandCode identifies an application-to-companion command.
type CommandCode uint8

// Command codes from examples/companion_radio/MyMesh.cpp.
const (
	CommandAppStart             CommandCode = 1
	CommandSendText             CommandCode = 2
	CommandSendChannelText      CommandCode = 3
	CommandGetContacts          CommandCode = 4
	CommandGetDeviceTime        CommandCode = 5
	CommandSetDeviceTime        CommandCode = 6
	CommandSendSelfAdvert       CommandCode = 7
	CommandSetAdvertName        CommandCode = 8
	CommandAddUpdateContact     CommandCode = 9
	CommandSyncNextMessage      CommandCode = 10
	CommandSetRadioParams       CommandCode = 11
	CommandSetRadioTXPower      CommandCode = 12
	CommandResetPath            CommandCode = 13
	CommandSetAdvertLatLon      CommandCode = 14
	CommandRemoveContact        CommandCode = 15
	CommandShareContact         CommandCode = 16
	CommandExportContact        CommandCode = 17
	CommandImportContact        CommandCode = 18
	CommandReboot               CommandCode = 19
	CommandGetBatteryAndStorage CommandCode = 20
	CommandSetTuningParams      CommandCode = 21
	CommandDeviceQuery          CommandCode = 22
	CommandExportPrivateKey     CommandCode = 23
	CommandImportPrivateKey     CommandCode = 24
	CommandSendRawData          CommandCode = 25
	CommandSendLogin            CommandCode = 26
	CommandSendStatusRequest    CommandCode = 27
	CommandHasConnection        CommandCode = 28
	CommandLogout               CommandCode = 29
	CommandGetContactByKey      CommandCode = 30
	CommandGetChannel           CommandCode = 31
	CommandSetChannel           CommandCode = 32
	CommandSignStart            CommandCode = 33
	CommandSignData             CommandCode = 34
	CommandSignFinish           CommandCode = 35
	CommandSendTracePath        CommandCode = 36
	CommandSetDevicePIN         CommandCode = 37
	CommandSetOtherParams       CommandCode = 38
	CommandSendTelemetryRequest CommandCode = 39
	CommandGetCustomVars        CommandCode = 40
	CommandSetCustomVar         CommandCode = 41
	CommandGetAdvertPath        CommandCode = 42
	CommandGetTuningParams      CommandCode = 43
	CommandSendBinaryRequest    CommandCode = 50
	CommandFactoryReset         CommandCode = 51
	CommandSendPathDiscovery    CommandCode = 52
	CommandSetFloodScopeKey     CommandCode = 54
	CommandSendControlData      CommandCode = 55
	CommandGetStats             CommandCode = 56
	CommandSendAnonymousRequest CommandCode = 57
	CommandSetAutoAddConfig     CommandCode = 58
	CommandGetAutoAddConfig     CommandCode = 59
	CommandGetAllowedRepeatFreq CommandCode = 60
	CommandSetPathHashMode      CommandCode = 61
	CommandSendChannelData      CommandCode = 62
	CommandSetDefaultFloodScope CommandCode = 63
	CommandGetDefaultFloodScope CommandCode = 64
	CommandSendRawPacket        CommandCode = 65
	CommandRunCLICommand        CommandCode = 66
)

// ResponseCode identifies a synchronous companion-to-application response.
type ResponseCode uint8

// Response codes from examples/companion_radio/MyMesh.cpp.
const (
	ResponseOK                ResponseCode = 0
	ResponseError             ResponseCode = 1
	ResponseContactsStart     ResponseCode = 2
	ResponseContact           ResponseCode = 3
	ResponseEndOfContacts     ResponseCode = 4
	ResponseSelfInfo          ResponseCode = 5
	ResponseSent              ResponseCode = 6
	ResponseContactMessage    ResponseCode = 7
	ResponseChannelMessage    ResponseCode = 8
	ResponseCurrentTime       ResponseCode = 9
	ResponseNoMoreMessages    ResponseCode = 10
	ResponseExportContact     ResponseCode = 11
	ResponseBatteryAndStorage ResponseCode = 12
	ResponseDeviceInfo        ResponseCode = 13
	ResponsePrivateKey        ResponseCode = 14
	ResponseDisabled          ResponseCode = 15
	ResponseContactMessageV3  ResponseCode = 16
	ResponseChannelMessageV3  ResponseCode = 17
	ResponseChannelInfo       ResponseCode = 18
	ResponseSignStart         ResponseCode = 19
	ResponseSignature         ResponseCode = 20
	ResponseCustomVars        ResponseCode = 21
	ResponseAdvertPath        ResponseCode = 22
	ResponseTuningParams      ResponseCode = 23
	ResponseStats             ResponseCode = 24
	ResponseAutoAddConfig     ResponseCode = 25
	ResponseAllowedRepeatFreq ResponseCode = 26
	ResponseChannelData       ResponseCode = 27
	ResponseDefaultFloodScope ResponseCode = 28
	ResponseCLIReply          ResponseCode = 29
)

// PushCode identifies an unsolicited companion-to-application notification.
type PushCode uint8

// Push codes from examples/companion_radio/MyMesh.cpp.
const (
	PushAdvert                PushCode = 0x80
	PushPathUpdated           PushCode = 0x81
	PushSendConfirmed         PushCode = 0x82
	PushMessagesWaiting       PushCode = 0x83
	PushRawData               PushCode = 0x84
	PushLoginSuccess          PushCode = 0x85
	PushLoginFail             PushCode = 0x86
	PushStatusResponse        PushCode = 0x87
	PushLogRXData             PushCode = 0x88
	PushTraceData             PushCode = 0x89
	PushNewAdvert             PushCode = 0x8a
	PushTelemetryResponse     PushCode = 0x8b
	PushBinaryResponse        PushCode = 0x8c
	PushPathDiscoveryResponse PushCode = 0x8d
	PushControlData           PushCode = 0x8e
	PushContactDeleted        PushCode = 0x8f
	PushContactsFull          PushCode = 0x90
)

// CommandError is carried in a ResponseError frame. Its numeric value is the
// reference protocol's error code.
type CommandError uint8

// Error codes from examples/companion_radio/MyMesh.cpp.
const (
	ErrUnsupportedCommand CommandError = 1
	ErrNotFound           CommandError = 2
	ErrTableFull          CommandError = 3
	ErrBadState           CommandError = 4
	ErrFileIO             CommandError = 5
	ErrIllegalArgument    CommandError = 6
)

// Error makes a companion error usable as a Go error while retaining the
// exact value that belongs on the wire.
func (e CommandError) Error() string {
	switch e {
	case ErrUnsupportedCommand:
		return "unsupported command"
	case ErrNotFound:
		return "not found"
	case ErrTableFull:
		return "table full"
	case ErrBadState:
		return "bad state"
	case ErrFileIO:
		return "file I/O"
	case ErrIllegalArgument:
		return "illegal argument"
	default:
		return fmt.Sprintf("companion error %d", uint8(e))
	}
}

// StatsType selects a response family for CommandGetStats.
type StatsType uint8

// Stats response families defined by the reference companion protocol.
const (
	StatsCore    StatsType = 0
	StatsRadio   StatsType = 1
	StatsPackets StatsType = 2
)
