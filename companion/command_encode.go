package companion

import (
	"encoding/binary"
	"fmt"

	"meshrunner.dev/pkg/meshcore"
)

// MarshalCommand encodes one typed command including its leading code.
//
//nolint:cyclop,funlen,gocognit,gocyclo,maintidx // Flat wire-registry cases are independent.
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
	case RunCLICommand:
		// Two characters is the reference's own floor: a shorter frame
		// misses this branch and earns an unsupported-command error,
		// so refusing here beats sending one that cannot run.
		if len(c.Line) < 2 {
			return nil, fmt.Errorf("%w: CLI command line is %d bytes, needs 2", ErrMalformedCommand, len(c.Line))
		}
		out = append([]byte{byte(CommandRunCLICommand)}, c.Line...)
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
	case ImportPrivateKey:
		out = append([]byte{byte(CommandImportPrivateKey)}, c.PrivateKey[:]...)
	case SendRawData:
		if !meshcore.ValidPathLen(c.PathLen) || meshcore.PathByteLen(c.PathLen) != len(c.Path) ||
			len(c.Data) < 4 {
			return nil, fmt.Errorf("%w: raw-data path descriptor 0x%02x has %d bytes and body %d",
				ErrMalformedCommand, c.PathLen, len(c.Path), len(c.Data))
		}
		out = []byte{byte(CommandSendRawData), c.PathLen}
		out = append(out, c.Path...)
		out = append(out, c.Data...)
	case SendLogin:
		out = append([]byte{byte(CommandSendLogin)}, c.PublicKey[:]...)
		out = append(out, c.Password...)
	case ContactRequest:
		switch c.Kind {
		case CommandSendStatusRequest, CommandHasConnection, CommandLogout:
		default:
			return nil, fmt.Errorf("%w: contact request command %d", ErrUnsupportedVariant, c.Kind)
		}
		out = append([]byte{byte(c.Kind)}, c.PublicKey[:]...)
	case SendTelemetryRequest:
		out = append([]byte{byte(CommandSendTelemetryRequest)}, c.Reserved[:]...)
		if !c.Self {
			out = append(out, c.PublicKey[:]...)
		}
	case ContactDataRequest:
		if c.Kind != CommandSendBinaryRequest && c.Kind != CommandSendAnonymousRequest || len(c.Data) == 0 {
			return nil, fmt.Errorf("%w: contact data command %d has %d bytes", ErrMalformedCommand,
				c.Kind, len(c.Data))
		}
		out = append([]byte{byte(c.Kind)}, c.PublicKey[:]...)
		out = append(out, c.Data...)
	case SendPathDiscovery:
		out = append([]byte{byte(CommandSendPathDiscovery), 0}, c.PublicKey[:]...)
	case SignData:
		if len(c.Data) == 0 {
			return nil, fmt.Errorf("%w: empty signing fragment", ErrMalformedCommand)
		}
		out = append([]byte{byte(CommandSignData)}, c.Data...)
	case SendTracePath:
		if err := validTracePath(c.Flags, c.Path); err != nil {
			return nil, err
		}
		out = []byte{byte(CommandSendTracePath)}
		out = binary.LittleEndian.AppendUint32(out, c.Tag)
		out = binary.LittleEndian.AppendUint32(out, c.Auth)
		out = append(out, c.Flags)
		out = append(out, c.Path...)
	case SetCustomVar:
		if c.Name == "" || len(c.Name)+len(c.Value) < 2 {
			return nil, fmt.Errorf("%w: custom variable needs name and value", ErrMalformedCommand)
		}
		out = append([]byte{byte(CommandSetCustomVar)}, c.Name...)
		out = append(out, ':')
		out = append(out, c.Value...)
	case GetAdvertPath:
		out = make([]byte, 0, 2+len(c.PublicKey))
		out = append(out, byte(CommandGetAdvertPath), c.Reserved)
		out = append(out, c.PublicKey[:]...)
	case Reboot:
		out = []byte{byte(CommandReboot), 'r', 'e', 'b', 'o', 'o', 't'}
	case FactoryReset:
		out = []byte{byte(CommandFactoryReset), 'r', 'e', 's', 'e', 't'}
	case SendControlData:
		if len(c.Data) == 0 || c.Data[0]&0x80 == 0 {
			return nil, fmt.Errorf("%w: control payload has no marker", ErrMalformedCommand)
		}
		out = append([]byte{byte(CommandSendControlData)}, c.Data...)
	case SendRawPacket:
		if len(c.Packet) < 2 {
			return nil, fmt.Errorf("%w: raw packet has %d bytes", ErrMalformedCommand, len(c.Packet))
		}
		out = make([]byte, 0, 2+len(c.Packet))
		out = append(out, byte(CommandSendRawPacket), c.Priority)
		out = append(out, c.Packet...)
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
		buf := make([]byte, 0, 5+len(c.Path)+len(c.Data))
		buf = append(buf, byte(CommandSendChannelData), c.Channel, c.PathLen)
		buf = append(buf, c.Path...)
		buf = binary.LittleEndian.AppendUint16(buf, c.DataType)
		buf = append(buf, c.Data...)
		out = buf
	case SetAutoAddConfig:
		buf := make([]byte, 0, 3)
		buf = append(buf, byte(CommandSetAutoAddConfig), c.Flags)
		if c.HasMaxHops || c.MaxHops != 0 {
			buf = append(buf, min(c.MaxHops, 64))
		}
		out = buf
	case SetPathHashMode:
		out = []byte{byte(CommandSetPathHashMode), 0, c.Mode}
	case SetFloodScope:
		switch {
		case c.Unscoped:
			out = []byte{byte(CommandSetFloodScopeKey), 1}
		case c.Null:
			out = []byte{byte(CommandSetFloodScopeKey), 0}
		default:
			buf := make([]byte, 2, 18)
			buf[0] = byte(CommandSetFloodScopeKey)
			buf = append(buf, c.Key[:]...)
			out = buf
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
