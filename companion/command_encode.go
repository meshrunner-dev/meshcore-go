package companion

import (
	"encoding/binary"
	"fmt"
)

// MarshalCommand encodes one typed command including its leading code.
func MarshalCommand(command Command) ([]byte, error) {
	if command == nil {
		return nil, fmt.Errorf("%w: nil command", ErrMalformedCommand)
	}
	var out []byte
	switch c := command.(type) {
	case SimpleCommand:
		out = []byte{byte(c.Kind)}
	case UnknownCommand:
		out = append([]byte{byte(c.Kind)}, c.Body...)
	case AppStart:
		out = make([]byte, 8, 8+len(c.Name))
		out[0] = byte(CommandAppStart)
		copy(out[1:8], c.Reserved[:])
		out = append(out, c.Name...)
	case DeviceQuery:
		out = []byte{byte(CommandDeviceQuery), c.TargetVersion}
	case GetContacts:
		out = []byte{byte(CommandGetContacts)}
		if c.HasSince {
			out = binary.LittleEndian.AppendUint32(out, c.Since)
		}
	case SetDeviceTime:
		out = []byte{byte(CommandSetDeviceTime)}
		out = binary.LittleEndian.AppendUint32(out, c.UnixSeconds)
	case SetAdvertName:
		if c.Name == "" {
			return nil, fmt.Errorf("%w: advert name command needs one byte", ErrMalformedCommand)
		}
		out = append([]byte{byte(CommandSetAdvertName)}, c.Name...)
	case SetAdvertLocation:
		out = []byte{byte(CommandSetAdvertLatLon)}
		out = binary.LittleEndian.AppendUint32(out, uint32(c.LatitudeE6))
		out = binary.LittleEndian.AppendUint32(out, uint32(c.LongitudeE6))
		if c.HasAltitude {
			out = binary.LittleEndian.AppendUint32(out, uint32(c.Altitude))
		}
	case SetRadioParams:
		out = []byte{byte(CommandSetRadioParams)}
		out = binary.LittleEndian.AppendUint32(out, c.FrequencyKHz)
		out = binary.LittleEndian.AppendUint32(out, c.BandwidthHz)
		out = append(out, c.Spreading, c.CodingRate, 0)
		if c.Repeat {
			out[len(out)-1] = 1
		}
	case SetRadioTXPower:
		out = []byte{byte(CommandSetRadioTXPower), byte(c.PowerDBm)}
	case GetChannel:
		out = []byte{byte(CommandGetChannel), c.Index}
	case SetChannel:
		out = make([]byte, 50)
		out[0], out[1] = byte(CommandSetChannel), c.Index
		putCString(out[2:34], c.Name)
		copy(out[34:50], c.Secret[:])
	case SetAutoAddConfig:
		out = []byte{byte(CommandSetAutoAddConfig), c.Flags, min(c.MaxHops, 64)}
	case SetPathHashMode:
		out = []byte{byte(CommandSetPathHashMode), 0, c.Mode}
	case SetFloodScope:
		switch {
		case c.Unscoped:
			out = []byte{byte(CommandSetFloodScopeKey), 1}
		case c.Null:
			out = []byte{byte(CommandSetFloodScopeKey), 0}
		default:
			out = make([]byte, 2, 18)
			out[0] = byte(CommandSetFloodScopeKey)
			out = append(out, c.Key[:]...)
		}
	case SetDefaultFloodScope:
		if c.Clear {
			out = []byte{byte(CommandSetDefaultFloodScope)}
		} else {
			if c.Name == "" || len(c.Name) > 30 {
				return nil, fmt.Errorf("%w: default scope name is empty or exceeds 30 bytes", ErrMalformedCommand)
			}
			out = make([]byte, 48)
			out[0] = byte(CommandSetDefaultFloodScope)
			putCString(out[1:32], c.Name)
			copy(out[32:48], c.Key[:])
		}
	default:
		return nil, fmt.Errorf("%w: no encoder for %T", ErrUnsupportedVariant, command)
	}
	if len(out) == 0 || len(out) > MaxPayload {
		return nil, fmt.Errorf("%w: encoded command length %d", ErrMalformedCommand, len(out))
	}
	return out, nil
}
