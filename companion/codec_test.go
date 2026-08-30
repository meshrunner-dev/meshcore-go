package companion

import (
	"bytes"
	"encoding/binary"
	"errors"
	"testing"
)

func TestDecodeStartupCommands(t *testing.T) {
	app, err := DecodeCommand([]byte{byte(CommandAppStart), 1, 2, 3, 4, 5, 6, 7, 'm', 'c', 'c', 'l', 'i'})
	if err != nil {
		t.Fatalf("AppStart: %v", err)
	}
	start, ok := app.(AppStart)
	if !ok || start.Name != "mccli" || start.Reserved != [7]byte{1, 2, 3, 4, 5, 6, 7} {
		t.Fatalf("AppStart = %#v", app)
	}

	query, err := DecodeCommand([]byte{byte(CommandDeviceQuery), 13})
	if err != nil {
		t.Fatalf("DeviceQuery: %v", err)
	}
	if q, ok := query.(DeviceQuery); !ok || q.TargetVersion != 13 {
		t.Fatalf("DeviceQuery = %#v", query)
	}
}

func TestDecodeRadioParamsGolden(t *testing.T) {
	wire := []byte{byte(CommandSetRadioParams)}
	wire = binary.LittleEndian.AppendUint32(wire, 869_525_000)
	wire = binary.LittleEndian.AppendUint32(wire, 62_500)
	wire = append(wire, 8, 5, 1)
	decoded, err := DecodeCommand(wire)
	if err != nil {
		t.Fatalf("DecodeCommand: %v", err)
	}
	got, ok := decoded.(SetRadioParams)
	if !ok || got.FrequencyHz != 869_525_000 || got.BandwidthHz != 62_500 || got.Spreading != 8 ||
		got.CodingRate != 5 || !got.Repeat {
		t.Fatalf("SetRadioParams = %#v", decoded)
	}
}

func TestTypedCommandsRoundTrip(t *testing.T) {
	commands := []Command{
		AppStart{Name: "mccli"}, DeviceQuery{TargetVersion: 13},
		GetContacts{Since: 42, HasSince: true}, SetDeviceTime{UnixSeconds: 1_800_000_000},
		SetAdvertName{Name: "Paris"},
		SetAdvertLocation{LatitudeE6: 48_856_600, LongitudeE6: 2_352_200, Altitude: 35, HasAltitude: true},
		SetRadioParams{FrequencyHz: 869_525_000, BandwidthHz: 62_500, Spreading: 8, CodingRate: 5},
		SetRadioTXPower{PowerDBm: -5}, GetChannel{Index: 2},
		SetChannel{Index: 1, Name: "ops", Secret: [16]byte{1, 2, 3}},
		SetAutoAddConfig{Flags: 0x0e, MaxHops: 4}, SetPathHashMode{Mode: 2},
		SetFloodScope{Unscoped: true}, SetFloodScope{Null: true}, SetFloodScope{Key: [16]byte{9}},
		SetDefaultFloodScope{Name: "fr", Key: [16]byte{8}}, SetDefaultFloodScope{Clear: true},
		SimpleCommand{Kind: CommandSyncNextMessage},
	}
	for _, command := range commands {
		wire, err := MarshalCommand(command)
		if err != nil {
			t.Errorf("%T marshal: %v", command, err)
			continue
		}
		decoded, err := DecodeCommand(wire)
		if err != nil {
			t.Errorf("%T decode: %v", command, err)
			continue
		}
		if decoded.Code() != command.Code() {
			t.Errorf("%T code = %d after round trip, want %d", command, decoded.Code(), command.Code())
		}
	}
}

func TestDecodeChannelRejectsReferenceUnsupportedSecret(t *testing.T) {
	wire := make([]byte, 66)
	wire[0] = byte(CommandSetChannel)
	if _, err := DecodeCommand(wire); !errors.Is(err, ErrUnsupportedVariant) {
		t.Fatalf("32-byte channel error = %v", err)
	}
}

func TestDeviceInfoGolden(t *testing.T) {
	got, err := MarshalResponse(DeviceInfo{
		ProtocolVersion: 13,
		MaxContacts:     100,
		MaxChannels:     8,
		PIN:             123456,
		BuildDate:       "14 Aug 2026",
		Model:           "Virtual Lotor Station",
		FirmwareVersion: "v1.17.1",
		PathHashMode:    2,
	})
	if err != nil {
		t.Fatalf("MarshalResponse: %v", err)
	}
	if len(got) != 82 || got[0] != byte(ResponseDeviceInfo) || got[1] != 13 || got[2] != 50 || got[3] != 8 ||
		binary.LittleEndian.Uint32(got[4:8]) != 123456 || got[80] != 0 || got[81] != 2 {
		t.Fatalf("DeviceInfo = % X", got)
	}
	if string(bytes.TrimRight(got[8:20], "\x00")) != "14 Aug 2026" ||
		string(bytes.TrimRight(got[20:60], "\x00")) != "Virtual Lotor Station" ||
		string(bytes.TrimRight(got[60:80], "\x00")) != "v1.17.1" {
		t.Fatalf("DeviceInfo strings = %q %q %q", got[8:20], got[20:60], got[60:80])
	}
}

func TestSelfInfoGoldenOffsets(t *testing.T) {
	var pub [32]byte
	for i := range pub {
		pub[i] = byte(i)
	}
	got, err := MarshalResponse(SelfInfo{
		AdvertType: 1, TXPowerDBm: 14, MaxTXPowerDBm: 22, PublicKey: pub,
		LatitudeE6: 48_856_600, LongitudeE6: 2_352_200,
		MultiACKs: 2, AdvertLocPolicy: 1, TelemetryMode: 0x15, ManualContacts: true,
		FrequencyHz: 869_525_000, BandwidthHz: 62_500, Spreading: 8, CodingRate: 5,
		Name: "Paris",
	})
	if err != nil {
		t.Fatalf("MarshalResponse: %v", err)
	}
	if len(got) != 63 || got[0] != byte(ResponseSelfInfo) || got[2] != 14 || got[3] != 22 ||
		!bytes.Equal(got[4:36], pub[:]) || int32(binary.LittleEndian.Uint32(got[36:40])) != 48_856_600 ||
		binary.LittleEndian.Uint32(got[48:52]) != 869_525_000 || string(got[58:]) != "Paris" {
		t.Fatalf("SelfInfo = % X", got)
	}
}

func TestStatusAndErrorResponses(t *testing.T) {
	got, err := MarshalResponse(StatusResponse(ResponseOK))
	if err != nil || !bytes.Equal(got, []byte{byte(ResponseOK)}) {
		t.Fatalf("OK = % X, %v", got, err)
	}
	got, err = MarshalResponse(ErrorResponse{Code: ErrorBadState})
	if err != nil || !bytes.Equal(got, []byte{byte(ResponseError), byte(ErrorBadState)}) {
		t.Fatalf("error = % X, %v", got, err)
	}
}

func TestEmptyRepeatRangesAndContactsEndAreExplicit(t *testing.T) {
	got, err := MarshalResponse(AllowedRepeatFrequencies{})
	if err != nil || !bytes.Equal(got, []byte{byte(ResponseAllowedRepeatFreq)}) {
		t.Fatalf("repeat ranges = % X, %v", got, err)
	}
	got, err = MarshalResponse(EndOfContacts{MostRecent: 0x12345678})
	want := []byte{byte(ResponseEndOfContacts), 0x78, 0x56, 0x34, 0x12}
	if err != nil || !bytes.Equal(got, want) {
		t.Fatalf("contacts end = % X, %v, want % X", got, err, want)
	}
}
