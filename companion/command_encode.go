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
	case SendText:
		if c.Text == "" {
			return nil, fmt.Errorf("%w: direct text is empty", ErrMalformedCommand)
		}
		out = []byte{byte(CommandSendText), c.TextType, c.Attempt}
		out = binary.LittleEndian.AppendUint32(out, c.UnixSeconds)
		out = append(out, c.RecipientPrefix[:]...)
		out = append(out, c.Text...)
	case SendChannelText:
		if c.Text == "" {
			return nil, fmt.Errorf("%w: channel text is empty", ErrMalformedCommand)
		}
		out = []byte{byte(CommandSendChannelText), c.TextType, c.Channel}
		out = binary.LittleEndian.AppendUint32(out, c.UnixSeconds)
		out = append(out, c.Text...)
	case SendSelfAdvert:
		out = []byte{byte(CommandSendSelfAdvert)}
		if c.Flood {
			out = append(out, 1)
		}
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
	case AddUpdateContact:
		out = marshalContact(byte(CommandAddUpdateContact), c.Contact)
	case ContactKey:
		switch c.Kind {
		case CommandResetPath, CommandRemoveContact, CommandShareContact, CommandGetContactByKey:
		default:
			return nil, fmt.Errorf("%w: contact-key command %d", ErrUnsupportedVariant, c.Kind)
		}
		out = append([]byte{byte(c.Kind)}, c.PublicKey[:]...)
	case ExportContact:
		out = []byte{byte(CommandExportContact)}
		if !c.Self {
			out = append(out, c.PublicKey[:]...)
		}
	case ImportContact:
		if len(c.Packet) < 98 {
			return nil, fmt.Errorf("%w: exported contact is %d bytes", ErrMalformedCommand, len(c.Packet))
		}
		out = append([]byte{byte(CommandImportContact)}, c.Packet...)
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
	case SetTuningParams:
		out = []byte{byte(CommandSetTuningParams)}
		out = binary.LittleEndian.AppendUint32(out, c.RXDelayMilli)
		out = binary.LittleEndian.AppendUint32(out, c.AirtimeFactorMilli)
	case SetDevicePIN:
		out = []byte{byte(CommandSetDevicePIN)}
		out = binary.LittleEndian.AppendUint32(out, c.PIN)
	case SetOtherParams:
		out = []byte{byte(CommandSetOtherParams), boolByte(c.ManualContacts)}
		if c.HasTelemetry || c.HasAdvertLoc || c.HasMultiACKs {
			out = append(out, c.TelemetryMode)
		}
		if c.HasAdvertLoc || c.HasMultiACKs {
			out = append(out, c.AdvertLocPolicy)
		}
		if c.HasMultiACKs {
			out = append(out, c.MultiACKs)
		}
	case GetStats:
		out = []byte{byte(CommandGetStats), byte(c.Type)}
	case GetChannel:
		out = []byte{byte(CommandGetChannel), c.Index}
	case SetChannel:
		out = make([]byte, 50)
		out[0], out[1] = byte(CommandSetChannel), c.Index
		putCString(out[2:34], c.Name)
		copy(out[34:50], c.Secret[:])
	case SendChannelData:
		pathBytes, err := companionPathBytes(c.PathLen)
		if err != nil || pathBytes != len(c.Path) {
			return nil, fmt.Errorf("%w: channel-data path descriptor 0x%02x has %d bytes",
				ErrMalformedCommand, c.PathLen, len(c.Path))
		}
		out = []byte{byte(CommandSendChannelData), c.Channel, c.PathLen}
		out = append(out, c.Path...)
		out = binary.LittleEndian.AppendUint16(out, c.DataType)
		out = append(out, c.Data...)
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

func marshalContact(code byte, contact Contact) []byte {
	out := make([]byte, 148)
	out[0] = code
	copy(out[1:33], contact.PublicKey[:])
	out[33], out[34], out[35] = contact.Type, contact.Flags, contact.PathLen
	copy(out[36:100], contact.Path[:])
	putCString(out[100:132], contact.Name)
	binary.LittleEndian.PutUint32(out[132:136], contact.LastAdvertUnix)
	binary.LittleEndian.PutUint32(out[136:140], uint32(contact.LatitudeE6))
	binary.LittleEndian.PutUint32(out[140:144], uint32(contact.LongitudeE6))
	binary.LittleEndian.PutUint32(out[144:148], contact.LastModifiedUnix)
	return out
}

func companionPathBytes(pathLen uint8) (int, error) {
	if pathLen == 0xff {
		return 0, nil
	}
	if pathLen>>6 == 3 {
		return 0, ErrMalformedCommand
	}
	n := int(pathLen&63) * (int(pathLen>>6) + 1)
	if n > 64 {
		return 0, ErrMalformedCommand
	}
	return n, nil
}

func boolByte(value bool) byte {
	if value {
		return 1
	}
	return 0
}
