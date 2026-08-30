package companion

import (
	"encoding/binary"
	"errors"
	"fmt"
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
// ErrorUnsupportedCommand without parsing the body itself.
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

// SetAdvertName changes the name carried by the station's advert.
type SetAdvertName struct {
	Name string
}

func (SetAdvertName) Code() CommandCode { return CommandSetAdvertName }
func (SetAdvertName) isCommand()        {}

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

// SetAutoAddConfig controls which advert types become contacts automatically.
type SetAutoAddConfig struct {
	Flags   uint8
	MaxHops uint8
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
	case CommandSetAutoAddConfig:
		if err := need(code, payload, 2); err != nil {
			return nil, err
		}
		cmd := SetAutoAddConfig{Flags: payload[1]}
		if len(payload) >= 3 {
			cmd.MaxHops = min(payload[2], 64)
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
	case CommandGetDeviceTime, CommandSendSelfAdvert, CommandSyncNextMessage,
		CommandGetBatteryAndStorage, CommandGetTuningParams, CommandGetAutoAddConfig,
		CommandGetAllowedRepeatFreq, CommandGetDefaultFloodScope:
		return SimpleCommand{Kind: code}, nil
	default:
		return UnknownCommand{Kind: code, Body: append([]byte(nil), payload[1:]...)}, nil
	}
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
