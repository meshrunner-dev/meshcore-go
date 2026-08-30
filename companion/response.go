package companion

import (
	"encoding/binary"
	"errors"
	"fmt"

	meshcore "meshrunner.dev/pkg/meshcore"
)

var ErrInvalidResponse = errors.New("invalid companion response")

// Response is one synchronous response or unsolicited push payload. Marshal
// returns the bytes carried inside the TCP/BLE envelope.
type Response interface {
	MarshalBinary() ([]byte, error)
}

// StatusResponse is one of the one-byte terminal responses.
type StatusResponse ResponseCode

func (r StatusResponse) MarshalBinary() ([]byte, error) {
	code := ResponseCode(r)
	switch code {
	case ResponseOK, ResponseNoMoreMessages, ResponseDisabled:
		return []byte{byte(code)}, nil
	default:
		return nil, fmt.Errorf("%w: response %d is not a terminal status", ErrInvalidResponse, code)
	}
}

// ErrorResponse carries a reference error code.
type ErrorResponse struct {
	Code ErrorCode
}

func (r ErrorResponse) MarshalBinary() ([]byte, error) {
	if r.Code == 0 {
		return nil, fmt.Errorf("%w: zero error code", ErrInvalidResponse)
	}
	return []byte{byte(ResponseError), byte(r.Code)}, nil
}

// ContactsStart begins the streamed contact list. Count is the total table
// size, not the number matching an optional Since filter.
type ContactsStart struct {
	Count uint32
}

// EndOfContacts terminates a streamed contact list and carries the newest
// last-modified value actually emitted, for the application's next Since.
type EndOfContacts struct {
	MostRecent uint32
}

func (r EndOfContacts) MarshalBinary() ([]byte, error) {
	out := []byte{byte(ResponseEndOfContacts)}
	return binary.LittleEndian.AppendUint32(out, r.MostRecent), nil
}

func (r ContactsStart) MarshalBinary() ([]byte, error) {
	out := []byte{byte(ResponseContactsStart)}
	return binary.LittleEndian.AppendUint32(out, r.Count), nil
}

// CurrentTime reports Unix seconds.
type CurrentTime struct {
	UnixSeconds uint32
}

func (r CurrentTime) MarshalBinary() ([]byte, error) {
	out := []byte{byte(ResponseCurrentTime)}
	return binary.LittleEndian.AppendUint32(out, r.UnixSeconds), nil
}

// BatteryAndStorage reports the reference board/storage readings.
type BatteryAndStorage struct {
	BatteryMillivolts uint16
	UsedKB            uint32
	TotalKB           uint32
}

func (r BatteryAndStorage) MarshalBinary() ([]byte, error) {
	out := make([]byte, 1, 11)
	out[0] = byte(ResponseBatteryAndStorage)
	out = binary.LittleEndian.AppendUint16(out, r.BatteryMillivolts)
	out = binary.LittleEndian.AppendUint32(out, r.UsedKB)
	out = binary.LittleEndian.AppendUint32(out, r.TotalKB)
	return out, nil
}

// DeviceInfo is the fixed v3+ device-query response. MaxContacts is the
// operator-facing count; the wire stores half of it in one byte.
type DeviceInfo struct {
	ProtocolVersion uint8
	MaxContacts     uint16
	MaxChannels     uint8
	PIN             uint32
	BuildDate       string
	Model           string
	FirmwareVersion string
	Repeat          bool
	PathHashMode    uint8
}

func (r DeviceInfo) MarshalBinary() ([]byte, error) {
	if r.MaxContacts > 510 || r.MaxContacts%2 != 0 {
		return nil, fmt.Errorf("%w: max contacts %d is not an even value in 0..510", ErrInvalidResponse, r.MaxContacts)
	}
	out := make([]byte, 82)
	out[0] = byte(ResponseDeviceInfo)
	out[1] = r.ProtocolVersion
	out[2] = byte(r.MaxContacts / 2)
	out[3] = r.MaxChannels
	binary.LittleEndian.PutUint32(out[4:8], r.PIN)
	putCString(out[8:20], r.BuildDate)
	putCString(out[20:60], r.Model)
	putCString(out[60:80], r.FirmwareVersion)
	if r.Repeat {
		out[80] = 1
	}
	out[81] = r.PathHashMode
	return out, nil
}

// SelfInfo is returned by AppStart. The reference protocol deliberately mixes
// units: frequency is encoded in kHz and bandwidth in Hz.
type SelfInfo struct {
	AdvertType      uint8
	TXPowerDBm      int8
	MaxTXPowerDBm   int8
	PublicKey       [meshcore.PubKeySize]byte
	LatitudeE6      int32
	LongitudeE6     int32
	MultiACKs       uint8
	AdvertLocPolicy uint8
	TelemetryMode   uint8
	ManualContacts  bool
	FrequencyKHz    uint32
	BandwidthHz     uint32
	Spreading       uint8
	CodingRate      uint8
	Name            string
}

func (r SelfInfo) MarshalBinary() ([]byte, error) {
	if len(r.Name) > MaxPayload-58 {
		return nil, fmt.Errorf("%w: self name is %d bytes, at most %d fit", ErrInvalidResponse, len(r.Name), MaxPayload-58)
	}
	out := make([]byte, 58, 58+len(r.Name))
	out[0] = byte(ResponseSelfInfo)
	out[1] = r.AdvertType
	out[2] = byte(r.TXPowerDBm)
	out[3] = byte(r.MaxTXPowerDBm)
	copy(out[4:36], r.PublicKey[:])
	binary.LittleEndian.PutUint32(out[36:40], uint32(r.LatitudeE6))
	binary.LittleEndian.PutUint32(out[40:44], uint32(r.LongitudeE6))
	out[44] = r.MultiACKs
	out[45] = r.AdvertLocPolicy
	out[46] = r.TelemetryMode
	if r.ManualContacts {
		out[47] = 1
	}
	binary.LittleEndian.PutUint32(out[48:52], r.FrequencyKHz)
	binary.LittleEndian.PutUint32(out[52:56], r.BandwidthHz)
	out[56] = r.Spreading
	out[57] = r.CodingRate
	return append(out, r.Name...), nil
}

// ChannelInfo reports one 16-byte-secret channel slot.
type ChannelInfo struct {
	Index  uint8
	Name   string
	Secret [16]byte
}

func (r ChannelInfo) MarshalBinary() ([]byte, error) {
	out := make([]byte, 50)
	out[0] = byte(ResponseChannelInfo)
	out[1] = r.Index
	putCString(out[2:34], r.Name)
	copy(out[34:50], r.Secret[:])
	return out, nil
}

// Sent reports the route, expected acknowledgement and suggested timeout for
// one accepted direct-message operation.
type Sent struct {
	Flood         bool
	ExpectedACK   uint32
	TimeoutMillis uint32
}

func (r Sent) MarshalBinary() ([]byte, error) {
	out := make([]byte, 10)
	out[0] = byte(ResponseSent)
	if r.Flood {
		out[1] = 1
	}
	binary.LittleEndian.PutUint32(out[2:6], r.ExpectedACK)
	binary.LittleEndian.PutUint32(out[6:10], r.TimeoutMillis)
	return out, nil
}

// AutoAddConfig reports the automatic contact admission bitmask and hop cap.
type AutoAddConfig struct {
	Flags   uint8
	MaxHops uint8
}

// FrequencyRange is one inclusive range accepted for companion-side
// repeating, in hertz.
type FrequencyRange struct {
	LowerHz uint32
	UpperHz uint32
}

// AllowedRepeatFrequencies reports the ranges in which the reference permits a
// companion to repeat. A virtual station that forbids repeating sends an empty
// list, which remains a valid response.
type AllowedRepeatFrequencies struct {
	Ranges []FrequencyRange
}

func (r AllowedRepeatFrequencies) MarshalBinary() ([]byte, error) {
	if 1+8*len(r.Ranges) > MaxPayload {
		return nil, fmt.Errorf("%w: %d repeat ranges do not fit", ErrInvalidResponse, len(r.Ranges))
	}
	out := make([]byte, 1, 1+8*len(r.Ranges))
	out[0] = byte(ResponseAllowedRepeatFreq)
	for _, item := range r.Ranges {
		if item.LowerHz > item.UpperHz {
			return nil, fmt.Errorf("%w: repeat range %d..%d is reversed",
				ErrInvalidResponse, item.LowerHz, item.UpperHz)
		}
		out = binary.LittleEndian.AppendUint32(out, item.LowerHz)
		out = binary.LittleEndian.AppendUint32(out, item.UpperHz)
	}
	return out, nil
}

func (r AutoAddConfig) MarshalBinary() ([]byte, error) {
	return []byte{byte(ResponseAutoAddConfig), r.Flags, r.MaxHops}, nil
}

// DefaultFloodScope reports the persistent default scope. Clear is encoded by
// the one-byte response the reference uses for a null scope.
type DefaultFloodScope struct {
	Clear bool
	Name  string
	Key   [16]byte
}

func (r DefaultFloodScope) MarshalBinary() ([]byte, error) {
	if r.Clear || r.Name == "" {
		return []byte{byte(ResponseDefaultFloodScope)}, nil
	}
	out := make([]byte, 48)
	out[0] = byte(ResponseDefaultFloodScope)
	putCString(out[1:32], r.Name)
	copy(out[32:48], r.Key[:])
	return out, nil
}

// MarshalResponse checks the common frame limit after invoking the concrete
// response codec.
func MarshalResponse(r Response) ([]byte, error) {
	if r == nil {
		return nil, fmt.Errorf("%w: nil response", ErrInvalidResponse)
	}
	out, err := r.MarshalBinary()
	if err != nil {
		return nil, err
	}
	if len(out) == 0 || len(out) > MaxPayload {
		return nil, fmt.Errorf("%w: encoded length %d", ErrInvalidResponse, len(out))
	}
	return out, nil
}

func putCString(dst []byte, value string) {
	clear(dst)
	// Leave a terminator exactly as the reference's strzcpy does. For an
	// empty destination there is, intentionally, nowhere to write.
	if len(dst) > 0 {
		copy(dst[:len(dst)-1], value)
	}
}
