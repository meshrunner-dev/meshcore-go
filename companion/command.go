package companion

import (
	"encoding/binary"
	"errors"
	"fmt"

	"meshrunner.dev/pkg/meshcore"
)

var (
	// ErrMalformedCommand reports a known command whose body is shorter or
	// structurally different from the reference format.
	ErrMalformedCommand = errors.New("malformed companion command")
	// ErrUnsupportedVariant reports a command code the reference knows but a
	// body variant it explicitly refuses, such as a 32-byte channel secret.
	ErrUnsupportedVariant = errors.New("unsupported companion command variant")
)

// Command is one decoded application-to-companion request.
type Command interface {
	Code() CommandCode
	isCommand()
}

// SimpleCommand carries a command whose reference handler reads no body.
type SimpleCommand struct {
	Kind CommandCode
}

func (c SimpleCommand) Code() CommandCode { return c.Kind }
func (SimpleCommand) isCommand()          {}

// UnknownCommand preserves an unrecognised code so a host can answer with
// ErrUnsupportedCommand without parsing the body itself.
type UnknownCommand struct {
	Kind CommandCode
	Body []byte
}

func (c UnknownCommand) Code() CommandCode { return c.Kind }
func (UnknownCommand) isCommand()          {}

// AppStart announces the controlling application. Reserved is retained so a
// recorder can reproduce the request even though firmware currently ignores
// it.
type AppStart struct {
	Reserved [7]byte
	Name     string
}

func (AppStart) Code() CommandCode { return CommandAppStart }
func (AppStart) isCommand()        {}

// DeviceQuery negotiates the highest companion protocol version understood by
// the application.
type DeviceQuery struct {
	TargetVersion uint8
}

func (DeviceQuery) Code() CommandCode { return CommandDeviceQuery }
func (DeviceQuery) isCommand()        {}

// GetContacts starts a contact-list iteration. Since is zero when the optional
// filter was omitted.
type GetContacts struct {
	Since    uint32
	HasSince bool
}

func (GetContacts) Code() CommandCode { return CommandGetContacts }
func (GetContacts) isCommand()        {}

// SetDeviceTime sets the companion RTC to Unix seconds.
type SetDeviceTime struct {
	UnixSeconds uint32
}

func (SetDeviceTime) Code() CommandCode { return CommandSetDeviceTime }
func (SetDeviceTime) isCommand()        {}

// SendText asks the companion to originate one direct or flooded message for
// a known contact. RecipientPrefix is the six-byte lookup key used by the
// reference application protocol, not a full MeshCore public key.
type SendText struct {
	TextType        uint8
	Attempt         uint8
	UnixSeconds     uint32
	RecipientPrefix [6]byte
	Text            string
}

func (SendText) Code() CommandCode { return CommandSendText }
func (SendText) isCommand()        {}

// SendChannelText asks the companion to flood a plain-text group message.
type SendChannelText struct {
	TextType    uint8
	Channel     uint8
	UnixSeconds uint32
	Text        string
}

func (SendChannelText) Code() CommandCode { return CommandSendChannelText }
func (SendChannelText) isCommand()        {}

// SendSelfAdvert asks for a zero-hop advert unless Flood is true.
type SendSelfAdvert struct {
	Flood bool
}

func (SendSelfAdvert) Code() CommandCode { return CommandSendSelfAdvert }
func (SendSelfAdvert) isCommand()        {}

// SetAdvertName changes the name carried by the station's advert.
type SetAdvertName struct {
	Name string
}

func (SetAdvertName) Code() CommandCode { return CommandSetAdvertName }
func (SetAdvertName) isCommand()        {}

// RunCLICommand carries one command line for the companion to run on its
// own behalf. The reference refuses a frame shorter than three bytes — the
// code and at least two characters — and answers with CLIReply.
type RunCLICommand struct {
	Line string
}

func (RunCLICommand) Code() CommandCode { return CommandRunCLICommand }
func (RunCLICommand) isCommand()        {}

// SetAdvertLocation stores integer millionths of a degree. Altitude is
// optional in the reference and presently retained but not acted upon.
type SetAdvertLocation struct {
	LatitudeE6  int32
	LongitudeE6 int32
	Altitude    int32
	HasAltitude bool
}

func (SetAdvertLocation) Code() CommandCode { return CommandSetAdvertLatLon }
func (SetAdvertLocation) isCommand()        {}

// Contact is the companion application's durable view of one MeshCore peer.
// PathLen is the encoded MeshCore path descriptor; 0xff means unknown. Path
// always occupies 64 bytes on this wire even when only a prefix is meaningful.
type Contact struct {
	PublicKey        [32]byte
	Type             uint8
	Flags            uint8
	PathLen          uint8
	Path             [64]byte
	Name             string
	LastAdvertUnix   uint32
	LatitudeE6       int32
	LongitudeE6      int32
	LastModifiedUnix uint32
}

// AddUpdateContact replaces or creates one contact. The encoder emits the
// complete current layout; the decoder also accepts the two older tails that
// omit location and/or the application-supplied last-modified time.
type AddUpdateContact struct {
	Contact

	HasLocation     bool
	HasLastModified bool
}

func (AddUpdateContact) Code() CommandCode { return CommandAddUpdateContact }
func (AddUpdateContact) isCommand()        {}

// ContactKey is used by commands that select a contact by full public key.
type ContactKey struct {
	Kind      CommandCode
	PublicKey [32]byte
}

func (c ContactKey) Code() CommandCode { return c.Kind }
func (ContactKey) isCommand()          {}

// ExportContact selects a contact for export. Self exports this station's own
// advert and therefore carries no key.
type ExportContact struct {
	Self      bool
	PublicKey [32]byte
}

func (ExportContact) Code() CommandCode { return CommandExportContact }
func (ExportContact) isCommand()        {}

// ImportContact carries the exported signed advert packet verbatim.
type ImportContact struct {
	Packet []byte
}

func (ImportContact) Code() CommandCode { return CommandImportContact }
func (ImportContact) isCommand()        {}

// SetRadioParams is the station's requested LoRa waveform. Repeat is decoded
// because it exists on the wire; a host remains responsible for refusing it
// when its architecture does not grant stations a forwarding role.
type SetRadioParams struct {
	// FrequencyKHz follows the reference's mixed-unit wire contract:
	// carrier frequency is in kHz while bandwidth is in Hz.
	FrequencyKHz uint32
	BandwidthHz  uint32
	Spreading    uint8
	CodingRate   uint8
	Repeat       bool
}

func (SetRadioParams) Code() CommandCode { return CommandSetRadioParams }
func (SetRadioParams) isCommand()        {}

// SetRadioTXPower requests a signed dBm value.
type SetRadioTXPower struct {
	PowerDBm int8
}

func (SetRadioTXPower) Code() CommandCode { return CommandSetRadioTXPower }
func (SetRadioTXPower) isCommand()        {}

// SetTuningParams changes the reference companion's two delay factors. Both
// values are fixed-point thousandths on the application wire.
type SetTuningParams struct {
	RXDelayMilli       uint32
	AirtimeFactorMilli uint32
}

func (SetTuningParams) Code() CommandCode { return CommandSetTuningParams }
func (SetTuningParams) isCommand()        {}

// SetDevicePIN changes the six-digit companion connection PIN. Zero disables
// the PIN, matching the reference.
type SetDevicePIN struct {
	PIN uint32
}

func (SetDevicePIN) Code() CommandCode { return CommandSetDevicePIN }
func (SetDevicePIN) isCommand()        {}

// SetOtherParams is the reference's progressively extended preferences
// command. Presence flags preserve the exact short variants.
type SetOtherParams struct {
	ManualContacts  bool
	TelemetryMode   uint8
	AdvertLocPolicy uint8
	MultiACKs       uint8
	HasTelemetry    bool
	HasAdvertLoc    bool
	HasMultiACKs    bool
}

func (SetOtherParams) Code() CommandCode { return CommandSetOtherParams }
func (SetOtherParams) isCommand()        {}

// GetStats selects one of the companion's three statistics layouts.
type GetStats struct {
	Type StatsType
}

func (GetStats) Code() CommandCode { return CommandGetStats }
func (GetStats) isCommand()        {}

// ImportPrivateKey replaces the companion identity with the firmware's
// expanded 64-byte private-key representation.
type ImportPrivateKey struct {
	PrivateKey [64]byte
}

func (ImportPrivateKey) Code() CommandCode { return CommandImportPrivateKey }
func (ImportPrivateKey) isCommand()        {}

// SendRawData originates an opaque direct payload. PathLen is the encoded
// path descriptor and Path the exact bytes it describes; the command
// cannot represent a flood.
type SendRawData struct {
	PathLen uint8
	Path    []byte
	Data    []byte
}

func (SendRawData) Code() CommandCode { return CommandSendRawData }
func (SendRawData) isCommand()        {}

// SendLogin asks a known contact to establish an authenticated session.
type SendLogin struct {
	PublicKey [32]byte
	Password  string
}

func (SendLogin) Code() CommandCode { return CommandSendLogin }
func (SendLogin) isCommand()        {}

// ContactRequest selects a contact for one of the bodyless remote operations.
type ContactRequest struct {
	Kind      CommandCode
	PublicKey [32]byte
}

func (c ContactRequest) Code() CommandCode { return c.Kind }
func (ContactRequest) isCommand()          {}

// SendTelemetryRequest selects self telemetry when Self is true, otherwise a
// known contact. Reserved is retained exactly as carried by the legacy wire.
type SendTelemetryRequest struct {
	Reserved  [3]byte
	Self      bool
	PublicKey [32]byte
}

func (SendTelemetryRequest) Code() CommandCode { return CommandSendTelemetryRequest }
func (SendTelemetryRequest) isCommand()        {}

// ContactDataRequest carries an opaque request to a known or anonymous peer.
type ContactDataRequest struct {
	Kind      CommandCode
	PublicKey [32]byte
	Data      []byte
}

func (c ContactDataRequest) Code() CommandCode { return c.Kind }
func (ContactDataRequest) isCommand()          {}

// SendPathDiscovery requests a flooded base-telemetry reply from a contact.
type SendPathDiscovery struct {
	PublicKey [32]byte
}

func (SendPathDiscovery) Code() CommandCode { return CommandSendPathDiscovery }
func (SendPathDiscovery) isCommand()        {}

// SignData appends one fragment to the active signing operation.
type SignData struct {
	Data []byte
}

func (SignData) Code() CommandCode { return CommandSignData }
func (SignData) isCommand()        {}

// SendTracePath originates one trace over the path whose hash width is encoded
// by the low two bits of Flags.
type SendTracePath struct {
	Tag   uint32
	Auth  uint32
	Flags uint8
	Path  []byte
}

func (SendTracePath) Code() CommandCode { return CommandSendTracePath }
func (SendTracePath) isCommand()        {}

// SetCustomVar changes one reference sensor setting.
type SetCustomVar struct {
	Name  string
	Value string
}

func (SetCustomVar) Code() CommandCode { return CommandSetCustomVar }
func (SetCustomVar) isCommand()        {}

// GetAdvertPath looks up the most recently witnessed advert path for a peer.
type GetAdvertPath struct {
	Reserved  uint8
	PublicKey [32]byte
}

func (GetAdvertPath) Code() CommandCode { return CommandGetAdvertPath }
func (GetAdvertPath) isCommand()        {}

// Reboot carries the fixed confirmation token required by the reference
// firmware.
type Reboot struct{}

func (Reboot) Code() CommandCode { return CommandReboot }
func (Reboot) isCommand()        {}

// FactoryReset carries the fixed confirmation token required by the
// reference firmware.
type FactoryReset struct{}

func (FactoryReset) Code() CommandCode { return CommandFactoryReset }
func (FactoryReset) isCommand()        {}

// SendControlData sends one zero-hop control payload. Its first byte must have
// the control marker bit set.
type SendControlData struct {
	Data []byte
}

func (SendControlData) Code() CommandCode { return CommandSendControlData }
func (SendControlData) isCommand()        {}

// SendRawPacket injects a complete MeshCore packet at the requested dispatcher
// priority.
type SendRawPacket struct {
	Priority uint8
	Packet   []byte
}

func (SendRawPacket) Code() CommandCode { return CommandSendRawPacket }
func (SendRawPacket) isCommand()        {}

// GetChannel selects one of the reference's channel slots.
type GetChannel struct {
	Index uint8
}

func (GetChannel) Code() CommandCode { return CommandGetChannel }
func (GetChannel) isCommand()        {}

// SetChannel replaces one channel slot. The companion protocol supports only
// 16-byte secrets even though an older 32-byte request variant still exists.
type SetChannel struct {
	Index  uint8
	Name   string
	Secret [16]byte
}

func (SetChannel) Code() CommandCode { return CommandSetChannel }
func (SetChannel) isCommand()        {}

// SendChannelData originates a group datagram. PathLen is 0xff for a flood;
// otherwise Path contains the exact encoded direct path bytes.
type SendChannelData struct {
	Channel  uint8
	PathLen  uint8
	Path     []byte
	DataType uint16
	Data     []byte
}

func (SendChannelData) Code() CommandCode { return CommandSendChannelData }
func (SendChannelData) isCommand()        {}

// SetAutoAddConfig controls which advert types become contacts automatically.
type SetAutoAddConfig struct {
	Flags      uint8
	MaxHops    uint8
	HasMaxHops bool
}

func (SetAutoAddConfig) Code() CommandCode { return CommandSetAutoAddConfig }
func (SetAutoAddConfig) isCommand()        {}

// SetPathHashMode selects a firmware path-hash mode. Subcommand zero is the
// only variant currently defined by the reference.
type SetPathHashMode struct {
	Mode uint8
}

func (SetPathHashMode) Code() CommandCode { return CommandSetPathHashMode }
func (SetPathHashMode) isCommand()        {}

// SetFloodScope selects a transport scope for newly originated floods. Null
// clears the override; Unscoped forces plain flooding; otherwise Key is used.
type SetFloodScope struct {
	Null     bool
	Unscoped bool
	Key      [16]byte
}

func (SetFloodScope) Code() CommandCode { return CommandSetFloodScopeKey }
func (SetFloodScope) isCommand()        {}

// SetDefaultFloodScope changes the station's persistent default scope. Clear
// removes it.
type SetDefaultFloodScope struct {
	Clear bool
	Name  string
	Key   [16]byte
}

func (SetDefaultFloodScope) Code() CommandCode { return CommandSetDefaultFloodScope }
func (SetDefaultFloodScope) isCommand()        {}

// DecodeCommand parses one payload including its leading command code.
//
//nolint:cyclop,funlen,gocognit,gocyclo,maintidx // Flat wire-registry cases are independent.
func DecodeCommand(payload []byte) (Command, error) {
	if len(payload) == 0 {
		return nil, fmt.Errorf("%w: empty payload", ErrMalformedCommand)
	}
	if len(payload) > MaxPayload {
		return nil, fmt.Errorf("%w: %d > %d", ErrPayloadTooLarge, len(payload), MaxPayload)
	}
	code := CommandCode(payload[0])
	switch code {
	case CommandAppStart:
		if err := need(code, payload, 8); err != nil {
			return nil, err
		}
		var reserved [7]byte
		copy(reserved[:], payload[1:8])
		return AppStart{Reserved: reserved, Name: cString(payload[8:])}, nil
	case CommandDeviceQuery:
		if err := need(code, payload, 2); err != nil {
			return nil, err
		}
		return DeviceQuery{TargetVersion: payload[1]}, nil
	case CommandGetContacts:
		var since uint32
		hasSince := len(payload) >= 5
		if len(payload) >= 5 {
			since = binary.LittleEndian.Uint32(payload[1:5])
		}
		return GetContacts{Since: since, HasSince: hasSince}, nil
	case CommandSetDeviceTime:
		if err := need(code, payload, 5); err != nil {
			return nil, err
		}
		return SetDeviceTime{UnixSeconds: binary.LittleEndian.Uint32(payload[1:5])}, nil
	case CommandSendText:
		if err := need(code, payload, 14); err != nil {
			return nil, err
		}
		cmd := SendText{
			TextType: payload[1], Attempt: payload[2],
			UnixSeconds: binary.LittleEndian.Uint32(payload[3:7]), Text: string(payload[13:]),
		}
		copy(cmd.RecipientPrefix[:], payload[7:13])
		return cmd, nil
	case CommandSendChannelText:
		if err := need(code, payload, 8); err != nil {
			return nil, err
		}
		return SendChannelText{TextType: payload[1], Channel: payload[2],
			UnixSeconds: binary.LittleEndian.Uint32(payload[3:7]), Text: string(payload[7:])}, nil
	case CommandSendSelfAdvert:
		return SendSelfAdvert{Flood: len(payload) >= 2 && payload[1] == 1}, nil
	case CommandRunCLICommand:
		if err := need(code, payload, 3); err != nil {
			return nil, err
		}
		return RunCLICommand{Line: cString(payload[1:])}, nil
	case CommandSetAdvertName:
		if err := need(code, payload, 2); err != nil {
			return nil, err
		}
		return SetAdvertName{Name: cString(payload[1:])}, nil
	case CommandSetAdvertLatLon:
		if err := need(code, payload, 9); err != nil {
			return nil, err
		}
		cmd := SetAdvertLocation{
			LatitudeE6:  int32(binary.LittleEndian.Uint32(payload[1:5])),
			LongitudeE6: int32(binary.LittleEndian.Uint32(payload[5:9])),
		}
		if len(payload) >= 13 {
			cmd.Altitude = int32(binary.LittleEndian.Uint32(payload[9:13]))
			cmd.HasAltitude = true
		}
		return cmd, nil
	case CommandAddUpdateContact:
		return decodeContactCommand(code, payload)
	case CommandResetPath, CommandRemoveContact, CommandShareContact, CommandGetContactByKey:
		if err := need(code, payload, 33); err != nil {
			return nil, err
		}
		cmd := ContactKey{Kind: code}
		copy(cmd.PublicKey[:], payload[1:33])
		return cmd, nil
	case CommandExportContact:
		cmd := ExportContact{Self: len(payload) < 33}
		if !cmd.Self {
			copy(cmd.PublicKey[:], payload[1:33])
		}
		return cmd, nil
	case CommandImportContact:
		if err := need(code, payload, 99); err != nil {
			return nil, err
		}
		return ImportContact{Packet: append([]byte(nil), payload[1:]...)}, nil
	case CommandSetRadioParams:
		if err := need(code, payload, 11); err != nil {
			return nil, err
		}
		cmd := SetRadioParams{
			FrequencyKHz: binary.LittleEndian.Uint32(payload[1:5]),
			BandwidthHz:  binary.LittleEndian.Uint32(payload[5:9]),
			Spreading:    payload[9],
			CodingRate:   payload[10],
		}
		if len(payload) >= 12 {
			cmd.Repeat = payload[11] != 0
		}
		return cmd, nil
	case CommandSetRadioTXPower:
		if err := need(code, payload, 2); err != nil {
			return nil, err
		}
		return SetRadioTXPower{PowerDBm: int8(payload[1])}, nil
	case CommandSetTuningParams:
		if err := need(code, payload, 9); err != nil {
			return nil, err
		}
		return SetTuningParams{RXDelayMilli: binary.LittleEndian.Uint32(payload[1:5]),
			AirtimeFactorMilli: binary.LittleEndian.Uint32(payload[5:9])}, nil
	case CommandSetDevicePIN:
		if err := need(code, payload, 5); err != nil {
			return nil, err
		}
		return SetDevicePIN{PIN: binary.LittleEndian.Uint32(payload[1:5])}, nil
	case CommandSetOtherParams:
		if err := need(code, payload, 2); err != nil {
			return nil, err
		}
		cmd := SetOtherParams{ManualContacts: payload[1] != 0}
		if len(payload) >= 3 {
			cmd.TelemetryMode, cmd.HasTelemetry = payload[2], true
		}
		if len(payload) >= 4 {
			cmd.AdvertLocPolicy, cmd.HasAdvertLoc = payload[3], true
		}
		if len(payload) >= 5 {
			cmd.MultiACKs, cmd.HasMultiACKs = payload[4], true
		}
		return cmd, nil
	case CommandGetStats:
		if err := need(code, payload, 2); err != nil {
			return nil, err
		}
		return GetStats{Type: StatsType(payload[1])}, nil
	case CommandImportPrivateKey:
		if err := need(code, payload, 65); err != nil {
			return nil, err
		}
		cmd := ImportPrivateKey{}
		copy(cmd.PrivateKey[:], payload[1:65])
		return cmd, nil
	case CommandSendRawData:
		if err := need(code, payload, 6); err != nil {
			return nil, err
		}
		descriptor := payload[1]
		if !meshcore.ValidPathLen(descriptor) {
			return nil, fmt.Errorf("%w: command %d path descriptor 0x%02x", ErrUnsupportedVariant, code, descriptor)
		}
		pathLen := meshcore.PathByteLen(descriptor)
		if 2+pathLen+4 > len(payload) {
			return nil, fmt.Errorf("%w: command %d has a short body", ErrMalformedCommand, code)
		}
		return SendRawData{PathLen: descriptor, Path: append([]byte(nil), payload[2:2+pathLen]...),
			Data: append([]byte(nil), payload[2+pathLen:]...)}, nil
	case CommandSendLogin:
		if err := need(code, payload, 33); err != nil {
			return nil, err
		}
		cmd := SendLogin{Password: cString(payload[33:])}
		copy(cmd.PublicKey[:], payload[1:33])
		return cmd, nil
	case CommandSendStatusRequest, CommandHasConnection, CommandLogout:
		if err := need(code, payload, 33); err != nil {
			return nil, err
		}
		cmd := ContactRequest{Kind: code}
		copy(cmd.PublicKey[:], payload[1:33])
		return cmd, nil
	case CommandSendTelemetryRequest:
		if err := need(code, payload, 4); err != nil {
			return nil, err
		}
		cmd := SendTelemetryRequest{Self: len(payload) == 4}
		copy(cmd.Reserved[:], payload[1:4])
		if !cmd.Self {
			if err := need(code, payload, 36); err != nil {
				return nil, err
			}
			copy(cmd.PublicKey[:], payload[4:36])
		}
		return cmd, nil
	case CommandSendBinaryRequest, CommandSendAnonymousRequest:
		if err := need(code, payload, 34); err != nil {
			return nil, err
		}
		cmd := ContactDataRequest{Kind: code, Data: append([]byte(nil), payload[33:]...)}
		copy(cmd.PublicKey[:], payload[1:33])
		return cmd, nil
	case CommandSendPathDiscovery:
		if err := need(code, payload, 34); err != nil {
			return nil, err
		}
		if payload[1] != 0 {
			return nil, fmt.Errorf("%w: command %d subcommand %d", ErrUnsupportedVariant, code, payload[1])
		}
		cmd := SendPathDiscovery{}
		copy(cmd.PublicKey[:], payload[2:34])
		return cmd, nil
	case CommandSignData:
		if err := need(code, payload, 2); err != nil {
			return nil, err
		}
		return SignData{Data: append([]byte(nil), payload[1:]...)}, nil
	case CommandSendTracePath:
		if err := need(code, payload, 11); err != nil {
			return nil, err
		}
		cmd := SendTracePath{Tag: binary.LittleEndian.Uint32(payload[1:5]),
			Auth: binary.LittleEndian.Uint32(payload[5:9]), Flags: payload[9],
			Path: append([]byte(nil), payload[10:]...)}
		if err := validTracePath(cmd.Flags, cmd.Path); err != nil {
			return nil, err
		}
		return cmd, nil
	case CommandSetCustomVar:
		if err := need(code, payload, 4); err != nil {
			return nil, err
		}
		body := cString(payload[1:])
		for i := range body {
			if body[i] == ':' {
				return SetCustomVar{Name: body[:i], Value: body[i+1:]}, nil
			}
		}
		return nil, fmt.Errorf("%w: command %d has no name separator", ErrMalformedCommand, code)
	case CommandGetAdvertPath:
		if err := need(code, payload, 34); err != nil {
			return nil, err
		}
		cmd := GetAdvertPath{Reserved: payload[1]}
		copy(cmd.PublicKey[:], payload[2:34])
		return cmd, nil
	case CommandReboot:
		if len(payload) < 7 || string(payload[1:7]) != "reboot" {
			return nil, fmt.Errorf("%w: command %d lacks confirmation token", ErrMalformedCommand, code)
		}
		return Reboot{}, nil
	case CommandFactoryReset:
		if len(payload) < 6 || string(payload[1:6]) != "reset" {
			return nil, fmt.Errorf("%w: command %d lacks confirmation token", ErrMalformedCommand, code)
		}
		return FactoryReset{}, nil
	case CommandSendControlData:
		if err := need(code, payload, 2); err != nil {
			return nil, err
		}
		if payload[1]&0x80 == 0 {
			return nil, fmt.Errorf("%w: command %d lacks control marker", ErrMalformedCommand, code)
		}
		return SendControlData{Data: append([]byte(nil), payload[1:]...)}, nil
	case CommandSendRawPacket:
		if err := need(code, payload, 4); err != nil {
			return nil, err
		}
		return SendRawPacket{Priority: payload[1], Packet: append([]byte(nil), payload[2:]...)}, nil
	case CommandGetChannel:
		if err := need(code, payload, 2); err != nil {
			return nil, err
		}
		return GetChannel{Index: payload[1]}, nil
	case CommandSetChannel:
		if len(payload) >= 66 {
			return nil, fmt.Errorf("%w: command %d uses a 32-byte channel secret", ErrUnsupportedVariant, code)
		}
		if err := need(code, payload, 50); err != nil {
			return nil, err
		}
		cmd := SetChannel{Index: payload[1], Name: cString(payload[2:34])}
		copy(cmd.Secret[:], payload[34:50])
		return cmd, nil
	case CommandSendChannelData:
		if err := need(code, payload, 5); err != nil {
			return nil, err
		}
		pathLen := payload[2]
		pathBytes := 0
		if pathLen != 0xff {
			if pathLen>>6 == 3 || int(pathLen&63)*(int(pathLen>>6)+1) > 64 {
				return nil, fmt.Errorf("%w: command %d path descriptor 0x%02x", ErrMalformedCommand, code, pathLen)
			}
			pathBytes = int(pathLen&63) * (int(pathLen>>6) + 1)
		}
		if err := need(code, payload, 5+pathBytes); err != nil {
			return nil, err
		}
		i := 3 + pathBytes
		return SendChannelData{Channel: payload[1], PathLen: pathLen,
			Path: append([]byte(nil), payload[3:i]...), DataType: binary.LittleEndian.Uint16(payload[i : i+2]),
			Data: append([]byte(nil), payload[i+2:]...)}, nil
	case CommandSetAutoAddConfig:
		if err := need(code, payload, 2); err != nil {
			return nil, err
		}
		cmd := SetAutoAddConfig{Flags: payload[1]}
		if len(payload) >= 3 {
			cmd.MaxHops = min(payload[2], 64)
			cmd.HasMaxHops = true
		}
		return cmd, nil
	case CommandSetPathHashMode:
		if err := need(code, payload, 3); err != nil {
			return nil, err
		}
		if payload[1] != 0 {
			return nil, fmt.Errorf("%w: command %d subcommand %d", ErrUnsupportedVariant, code, payload[1])
		}
		return SetPathHashMode{Mode: payload[2]}, nil
	case CommandSetFloodScopeKey:
		if err := need(code, payload, 2); err != nil {
			return nil, err
		}
		switch payload[1] {
		case 0:
			cmd := SetFloodScope{Null: len(payload) < 18}
			if !cmd.Null {
				copy(cmd.Key[:], payload[2:18])
			}
			return cmd, nil
		case 1:
			return SetFloodScope{Unscoped: true}, nil
		default:
			return nil, fmt.Errorf("%w: command %d subcommand %d", ErrUnsupportedVariant, code, payload[1])
		}
	case CommandSetDefaultFloodScope:
		if len(payload) < 48 {
			return SetDefaultFloodScope{Clear: true}, nil
		}
		cmd := SetDefaultFloodScope{Name: cString(payload[1:32])}
		copy(cmd.Key[:], payload[32:48])
		return cmd, nil
	case CommandGetDeviceTime, CommandSyncNextMessage,
		CommandGetBatteryAndStorage, CommandGetTuningParams, CommandGetAutoAddConfig,
		CommandGetAllowedRepeatFreq, CommandGetDefaultFloodScope, CommandExportPrivateKey,
		CommandSignStart, CommandSignFinish, CommandGetCustomVars:
		return SimpleCommand{Kind: code}, nil
	default:
		return UnknownCommand{Kind: code, Body: append([]byte(nil), payload[1:]...)}, nil
	}
}

func validTracePath(flags uint8, path []byte) error {
	width := 1 << (flags & 0x03)
	if len(path) == 0 || len(path)%width != 0 || len(path)/width > 64 {
		return fmt.Errorf("%w: trace path has %d bytes at width %d", ErrMalformedCommand, len(path), width)
	}
	return nil
}

func decodeContactCommand(code CommandCode, payload []byte) (Command, error) {
	// Through last_advert_timestamp is the oldest complete layout. The
	// reference's outer length check is shorter than what it subsequently
	// reads; accepting that undefined read would not be a compatible format.
	if err := need(code, payload, 136); err != nil {
		return nil, err
	}
	cmd := AddUpdateContact{}
	copy(cmd.PublicKey[:], payload[1:33])
	cmd.Type, cmd.Flags, cmd.PathLen = payload[33], payload[34], payload[35]
	if cmd.PathLen != 0xff && (cmd.PathLen>>6 == 3 || int(cmd.PathLen&63)*(int(cmd.PathLen>>6)+1) > 64) {
		return nil, fmt.Errorf("%w: command %d path descriptor 0x%02x", ErrMalformedCommand, code, cmd.PathLen)
	}
	copy(cmd.Path[:], payload[36:100])
	cmd.Name = cString(payload[100:132])
	cmd.LastAdvertUnix = binary.LittleEndian.Uint32(payload[132:136])
	if len(payload) >= 144 {
		cmd.LatitudeE6 = int32(binary.LittleEndian.Uint32(payload[136:140]))
		cmd.LongitudeE6 = int32(binary.LittleEndian.Uint32(payload[140:144]))
		cmd.HasLocation = true
	}
	if len(payload) >= 148 {
		cmd.LastModifiedUnix = binary.LittleEndian.Uint32(payload[144:148])
		cmd.HasLastModified = true
	}
	return cmd, nil
}

func need(code CommandCode, payload []byte, n int) error {
	if len(payload) < n {
		return fmt.Errorf("%w: command %d has %d bytes, needs %d", ErrMalformedCommand, code, len(payload), n)
	}
	return nil
}

func cString(b []byte) string {
	for i, c := range b {
		if c == 0 {
			return string(b[:i])
		}
	}
	return string(b)
}
