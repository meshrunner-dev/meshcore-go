package companion

import (
	"bytes"
	"encoding/binary"
	"errors"
	"testing"

	meshcore "meshrunner.dev/pkg/meshcore"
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
	wire = binary.LittleEndian.AppendUint32(wire, 869_525)
	wire = binary.LittleEndian.AppendUint32(wire, 62_500)
	wire = append(wire, 8, 5, 1)
	decoded, err := DecodeCommand(wire)
	if err != nil {
		t.Fatalf("DecodeCommand: %v", err)
	}
	got, ok := decoded.(SetRadioParams)
	if !ok || got.FrequencyKHz != 869_525 || got.BandwidthHz != 62_500 || got.Spreading != 8 ||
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
		SendText{TextType: 0, Attempt: 2, UnixSeconds: 1_800_000_000,
			RecipientPrefix: [6]byte{1, 2, 3, 4, 5, 6}, Text: "hello"},
		SendChannelText{TextType: 0, Channel: 1, UnixSeconds: 1_800_000_001, Text: "ops"},
		SendSelfAdvert{}, SendSelfAdvert{Flood: true},
		RunCLICommand{Line: "get name"},
		SetRadioParams{FrequencyKHz: 869_525, BandwidthHz: 62_500, Spreading: 8, CodingRate: 5},
		SetRadioTXPower{PowerDBm: -5},
		SetTuningParams{RXDelayMilli: 2500, AirtimeFactorMilli: 1250},
		SetDevicePIN{PIN: 123456},
		SetOtherParams{ManualContacts: true, TelemetryMode: 0x16, AdvertLocPolicy: 1,
			MultiACKs: 1, HasTelemetry: true, HasAdvertLoc: true, HasMultiACKs: true},
		GetStats{Type: StatsRadio}, GetChannel{Index: 2},
		ImportPrivateKey{PrivateKey: [64]byte{0: 1, 63: 2}},
		SendRawData{PathLen: 0x02, Path: []byte{1, 2}, Data: []byte{3, 4, 5, 6}},
		SendRawData{PathLen: 0x81, Path: []byte{1, 2, 3}, Data: []byte{4, 5, 6, 7}},
		SendLogin{PublicKey: [32]byte{1}, Password: "secret"},
		ContactRequest{Kind: CommandSendStatusRequest, PublicKey: [32]byte{2}},
		ContactRequest{Kind: CommandHasConnection, PublicKey: [32]byte{3}},
		ContactRequest{Kind: CommandLogout, PublicKey: [32]byte{4}},
		SendTelemetryRequest{Self: true, Reserved: [3]byte{1, 2, 3}},
		SendTelemetryRequest{PublicKey: [32]byte{5}},
		ContactDataRequest{Kind: CommandSendBinaryRequest, PublicKey: [32]byte{6}, Data: []byte{7}},
		ContactDataRequest{Kind: CommandSendAnonymousRequest, PublicKey: [32]byte{8}, Data: []byte{9}},
		SendPathDiscovery{PublicKey: [32]byte{10}}, SignData{Data: []byte("fragment")},
		SendTracePath{Tag: 1, Auth: 2, Flags: 1, Path: []byte{3, 4}},
		SetCustomVar{Name: "gps", Value: "1"}, GetAdvertPath{PublicKey: [32]byte{11}},
		Reboot{}, FactoryReset{}, SendControlData{Data: []byte{0x80, 1}},
		SendRawPacket{Priority: 2, Packet: []byte{3, 4}},
		SetChannel{Index: 1, Name: "ops", Secret: [16]byte{1, 2, 3}},
		SendChannelData{Channel: 1, PathLen: 0xff, DataType: 42, Data: []byte{7, 8}},
		SendChannelData{Channel: 1, PathLen: 0x02, Path: []byte{4, 5}, DataType: 43},
		SetAutoAddConfig{Flags: 0x0e, MaxHops: 4, HasMaxHops: true}, SetPathHashMode{Mode: 2},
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

func TestCLICommandAndReplyGolden(t *testing.T) {
	// The reference reads the line from byte 1 to the end of the frame
	// and answers RESP_CODE_CLI_REPLY the same way.
	line, err := MarshalCommand(RunCLICommand{Line: "get name"})
	want := append([]byte{66}, "get name"...)
	if err != nil || !bytes.Equal(line, want) {
		t.Fatalf("CLI command = % X, %v", line, err)
	}
	decoded, err := DecodeCommand(want)
	if err != nil {
		t.Fatalf("CLI command decode: %v", err)
	}
	if got, ok := decoded.(RunCLICommand); !ok || got.Line != "get name" {
		t.Fatalf("decoded CLI command = %#v", decoded)
	}
	// A companion may null-terminate the line, as the reference does
	// before running it.
	terminated, err := DecodeCommand(append(append([]byte{66}, "get name"...), 0))
	if err != nil {
		t.Fatalf("null-terminated CLI command decode: %v", err)
	}
	if got, ok := terminated.(RunCLICommand); !ok || got.Line != "get name" {
		t.Fatalf("null-terminated CLI command = %#v", terminated)
	}
	// Under three bytes the reference runs nothing, so neither end
	// pretends the frame is a command.
	if _, err := DecodeCommand([]byte{66, 'x'}); !errors.Is(err, ErrMalformedCommand) {
		t.Fatalf("one-character CLI command error = %v, want malformed command", err)
	}
	if _, err := MarshalCommand(RunCLICommand{Line: "x"}); !errors.Is(err, ErrMalformedCommand) {
		t.Fatalf("one-character CLI encode error = %v, want malformed command", err)
	}
	reply, err := MarshalResponse(CLIReply{Text: "FR94VIN"})
	if err != nil || !bytes.Equal(reply, append([]byte{29}, "FR94VIN"...)) {
		t.Fatalf("CLI reply = % X, %v", reply, err)
	}
	// The reply is a response, not a push: a mailbox may carry it back.
	if _, err := MarshalResponse(EncodedResponse{Payload: reply}); err != nil {
		t.Fatalf("durable CLI reply: %v", err)
	}
}

func TestSendRawDataPathDescriptorGolden(t *testing.T) {
	// Since 1.18.0 the reference reads the path length as a descriptor:
	// 0x41 is one hop of a two-byte hash, not sixty-five path bytes.
	wire := []byte{25, 0x41, 0xaa, 0xbb, 1, 2, 3, 4}
	decoded, err := DecodeCommand(wire)
	if err != nil {
		t.Fatalf("raw data decode: %v", err)
	}
	got, ok := decoded.(SendRawData)
	if !ok || got.PathLen != 0x41 || !bytes.Equal(got.Path, []byte{0xaa, 0xbb}) ||
		!bytes.Equal(got.Data, []byte{1, 2, 3, 4}) {
		t.Fatalf("decoded raw data = %#v", decoded)
	}
	encoded, err := MarshalCommand(got)
	if err != nil || !bytes.Equal(encoded, wire) {
		t.Fatalf("raw data = % X, %v", encoded, err)
	}
	for _, descriptor := range []byte{0xff, 0xc1, 0x7f} {
		if _, err := DecodeCommand([]byte{25, descriptor, 1, 2, 3, 4}); !errors.Is(err, ErrUnsupportedVariant) {
			t.Errorf("descriptor 0x%02x error = %v, want unsupported variant", descriptor, err)
		}
	}
	if _, err := DecodeCommand(wire[:7]); !errors.Is(err, ErrMalformedCommand) {
		t.Fatalf("short raw data error = %v, want malformed command", err)
	}
	for _, command := range []SendRawData{
		{PathLen: 0x41, Path: []byte{0xaa}, Data: []byte{1, 2, 3, 4}},
		{PathLen: 0xff, Data: []byte{1, 2, 3, 4}},
		{PathLen: 0x41, Path: []byte{0xaa, 0xbb}, Data: []byte{1, 2, 3}},
	} {
		if _, err := MarshalCommand(command); !errors.Is(err, ErrMalformedCommand) {
			t.Errorf("%#v encode error = %v, want malformed command", command, err)
		}
	}
}

func TestExtendedCommandsGolden(t *testing.T) {
	reboot, err := MarshalCommand(Reboot{})
	if err != nil || !bytes.Equal(reboot, []byte{19, 'r', 'e', 'b', 'o', 'o', 't'}) {
		t.Fatalf("reboot command = % X, %v", reboot, err)
	}
	if _, err := DecodeCommand([]byte{19}); !errors.Is(err, ErrMalformedCommand) {
		t.Fatalf("tokenless reboot error = %v, want malformed command", err)
	}
	trace, err := MarshalCommand(SendTracePath{
		Tag: 0x11223344, Auth: 0x55667788, Flags: 1, Path: []byte{0xaa, 0xbb, 0xcc, 0xdd},
	})
	wantTrace := []byte{36, 0x44, 0x33, 0x22, 0x11, 0x88, 0x77, 0x66, 0x55, 1,
		0xaa, 0xbb, 0xcc, 0xdd}
	if err != nil || !bytes.Equal(trace, wantTrace) {
		t.Fatalf("trace command = % X, %v", trace, err)
	}
	telemetry, err := MarshalCommand(SendTelemetryRequest{
		Reserved: [3]byte{1, 2, 3}, PublicKey: [32]byte{0: 0xa1, 31: 0xaf},
	})
	if err != nil || len(telemetry) != 36 || !bytes.Equal(telemetry[:5], []byte{39, 1, 2, 3, 0xa1}) ||
		telemetry[35] != 0xaf {
		t.Fatalf("telemetry command = % X, %v", telemetry, err)
	}
}

func TestAutoAddMaxHopsPresence(t *testing.T) {
	decoded, err := DecodeCommand([]byte{byte(CommandSetAutoAddConfig), 0x0e})
	short, ok := decoded.(SetAutoAddConfig)
	if err != nil || !ok || short.Flags != 0x0e || short.HasMaxHops {
		t.Fatalf("short auto-add = %#v, %v", decoded, err)
	}
	decoded, err = DecodeCommand([]byte{byte(CommandSetAutoAddConfig), 0x0e, 0})
	complete, ok := decoded.(SetAutoAddConfig)
	if err != nil || !ok || !complete.HasMaxHops || complete.MaxHops != 0 {
		t.Fatalf("complete auto-add = %#v, %v", decoded, err)
	}
	wire, err := MarshalCommand(SetAutoAddConfig{Flags: 1})
	if err != nil || !bytes.Equal(wire, []byte{byte(CommandSetAutoAddConfig), 1}) {
		t.Fatalf("short auto-add wire = % X, %v", wire, err)
	}
}

func TestPreferenceAndStatsResponsesGolden(t *testing.T) {
	tests := []struct {
		name     string
		response Response
		want     []byte
	}{
		{
			name:     "tuning",
			response: TuningParams{RXDelayMilli: 0x11223344, AirtimeFactorMilli: 0x55667788},
			want:     []byte{23, 0x44, 0x33, 0x22, 0x11, 0x88, 0x77, 0x66, 0x55},
		},
		{
			name: "core stats",
			response: CoreStats{BatteryMillivolts: 3700, UptimeSeconds: 42,
				ErrorFlags: 3, QueueLength: 2},
			want: []byte{24, 0, 0x74, 0x0e, 42, 0, 0, 0, 3, 0, 2},
		},
		{
			name: "radio stats",
			response: RadioStats{NoiseFloorDBm: -110, LastRSSIDBm: -90, LastSNRx4: 17,
				TXAirSeconds: 4, RXAirSeconds: 5},
			want: []byte{24, 1, 0x92, 0xff, 0xa6, 17, 4, 0, 0, 0, 5, 0, 0, 0},
		},
		{
			name: "packet stats",
			response: PacketStats{Received: 1, Sent: 2, SentFlood: 3, SentDirect: 4,
				ReceivedFlood: 5, ReceivedDirect: 6, ReceiveErrors: 7},
			want: []byte{24, 2,
				1, 0, 0, 0, 2, 0, 0, 0, 3, 0, 0, 0, 4, 0, 0, 0,
				5, 0, 0, 0, 6, 0, 0, 0, 7, 0, 0, 0},
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			got, err := MarshalResponse(test.response)
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(got, test.want) {
				t.Fatalf("response = % X, want % X", got, test.want)
			}
		})
	}
}

func TestIdentityAndUtilityResponsesGolden(t *testing.T) {
	key := [64]byte{0: 1, 63: 2}
	signature := [64]byte{0: 3, 63: 4}
	tests := []struct {
		response Response
		want     []byte
	}{
		{PrivateKey{Key: key}, append([]byte{14}, key[:]...)},
		{SignStart{MaxBytes: 8192}, []byte{19, 0, 0, 0x20, 0, 0}},
		{Signature{Value: signature}, append([]byte{20}, signature[:]...)},
		{CustomVars{Value: "gps:1,temp:c"}, []byte("\x15gps:1,temp:c")},
		{AdvertPath{ReceivedUnix: 0x11223344, PathLen: 0x41, Path: []byte{7, 8}},
			[]byte{22, 0x44, 0x33, 0x22, 0x11, 0x41, 7, 8}},
	}
	for _, test := range tests {
		got, err := MarshalResponse(test.response)
		if err != nil || !bytes.Equal(got, test.want) {
			t.Errorf("%T = % X, %v; want % X", test.response, got, err, test.want)
		}
	}
}

func TestContactCommandAndResponseGolden(t *testing.T) {
	contact := Contact{
		PublicKey: [32]byte{0: 0xa1, 31: 0xaf}, Type: 1, Flags: 6, PathLen: 0x42,
		Path: [64]byte{0: 0x11, 5: 0x22}, Name: "Paris", LastAdvertUnix: 0x11223344,
		LatitudeE6: 48_856_600, LongitudeE6: 2_352_200, LastModifiedUnix: 0x55667788,
	}
	wire, err := MarshalCommand(AddUpdateContact{Contact: contact, HasLocation: true, HasLastModified: true})
	if err != nil {
		t.Fatal(err)
	}
	if len(wire) != 148 || wire[0] != byte(CommandAddUpdateContact) || wire[33] != 1 ||
		wire[34] != 6 || wire[35] != 0x42 || wire[36] != 0x11 || wire[41] != 0x22 ||
		string(bytes.TrimRight(wire[100:132], "\x00")) != "Paris" ||
		binary.LittleEndian.Uint32(wire[132:136]) != 0x11223344 ||
		int32(binary.LittleEndian.Uint32(wire[136:140])) != 48_856_600 ||
		binary.LittleEndian.Uint32(wire[144:148]) != 0x55667788 {
		t.Fatalf("contact command = % X", wire)
	}
	decoded, err := DecodeCommand(wire)
	got, ok := decoded.(AddUpdateContact)
	if err != nil || !ok || got.Contact != contact || !got.HasLocation || !got.HasLastModified {
		t.Fatalf("decoded contact = %#v, %v", decoded, err)
	}

	response, err := MarshalResponse(ContactResponse{Contact: contact})
	if err != nil || len(response) != 148 || response[0] != byte(ResponseContact) ||
		!bytes.Equal(response[1:], wire[1:]) {
		t.Fatalf("contact response = % X, %v", response, err)
	}
}

func TestDecodeContactAcceptsReferenceOptionalTails(t *testing.T) {
	base := make([]byte, 136)
	base[0], base[35] = byte(CommandAddUpdateContact), 0xff
	for _, n := range []int{136, 144, 148} {
		wire := append([]byte(nil), base...)
		wire = append(wire, make([]byte, n-len(wire))...)
		decoded, err := DecodeCommand(wire)
		got, ok := decoded.(AddUpdateContact)
		if err != nil || !ok || got.HasLocation != (n >= 144) || got.HasLastModified != (n >= 148) {
			t.Errorf("length %d = %#v, %v", n, decoded, err)
		}
	}
	if _, err := DecodeCommand(base[:135]); !errors.Is(err, ErrMalformedCommand) {
		t.Fatalf("short contact error = %v", err)
	}
}

func TestMailboxResponsesGolden(t *testing.T) {
	legacyDirect, err := MarshalResponse(ContactMessage{
		SenderPrefix: [6]byte{1, 2, 3, 4, 5, 6}, PathLen: 2,
		TextType: meshcore.TxtTypeSignedPlain, UnixSeconds: 0x11223344,
		SignedPrefix: []byte{7, 8, 9, 10}, Text: "hello",
	})
	wantLegacyDirect := []byte{byte(ResponseContactMessage), 1, 2, 3, 4, 5, 6,
		2, meshcore.TxtTypeSignedPlain, 0x44, 0x33, 0x22, 0x11, 7, 8, 9, 10,
		'h', 'e', 'l', 'l', 'o'}
	if err != nil || !bytes.Equal(legacyDirect, wantLegacyDirect) {
		t.Fatalf("legacy direct mailbox = % X, %v", legacyDirect, err)
	}
	legacyGroup, err := MarshalResponse(ChannelMessage{
		Channel: 3, PathLen: 2, TextType: meshcore.TxtTypePlain,
		UnixSeconds: 0x11223344, Text: "ops",
	})
	wantLegacyGroup := []byte{byte(ResponseChannelMessage), 3, 2, 0,
		0x44, 0x33, 0x22, 0x11, 'o', 'p', 's'}
	if err != nil || !bytes.Equal(legacyGroup, wantLegacyGroup) {
		t.Fatalf("legacy group mailbox = % X, %v", legacyGroup, err)
	}

	direct, err := MarshalResponse(ContactMessageV3{
		SNRx4: -9, SenderPrefix: [6]byte{1, 2, 3, 4, 5, 6}, PathLen: 0xff,
		TextType: 0, UnixSeconds: 0x11223344, Text: "hi",
	})
	wantDirect := []byte{byte(ResponseContactMessageV3), 0xf7, 0, 0, 1, 2, 3, 4, 5, 6,
		0xff, 0, 0x44, 0x33, 0x22, 0x11, 'h', 'i'}
	if err != nil || !bytes.Equal(direct, wantDirect) {
		t.Fatalf("direct mailbox = % X, %v", direct, err)
	}
	group, err := MarshalResponse(ChannelMessageV3{
		SNRx4: 8, Channel: 3, PathLen: 2, TextType: 0, UnixSeconds: 0x01020304, Text: "ok",
	})
	wantGroup := []byte{byte(ResponseChannelMessageV3), 8, 0, 0, 3, 2, 0,
		4, 3, 2, 1, 'o', 'k'}
	if err != nil || !bytes.Equal(group, wantGroup) {
		t.Fatalf("group mailbox = % X, %v", group, err)
	}
	data, err := MarshalResponse(ChannelData{SNRx4: -4, Channel: 2, PathLen: 0xff,
		DataType: 0x1234, Data: []byte{9, 8}})
	wantData := []byte{byte(ResponseChannelData), 0xfc, 0, 0, 2, 0xff, 0x34, 0x12, 2, 9, 8}
	if err != nil || !bytes.Equal(data, wantData) {
		t.Fatalf("channel data = % X, %v", data, err)
	}
}

func TestLoginExpectedACKReferenceBytes(t *testing.T) {
	publicKey := [meshcore.PubKeySize]byte{1, 2, 3, 4, 5}
	if got := LoginExpectedACK(publicKey); got != 0x04030201 {
		t.Fatalf("login expected ACK = %08x, want 04030201", got)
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
		FrequencyKHz: 869_525, BandwidthHz: 62_500, Spreading: 8, CodingRate: 5,
		Name: "Paris",
	})
	if err != nil {
		t.Fatalf("MarshalResponse: %v", err)
	}
	if len(got) != 63 || got[0] != byte(ResponseSelfInfo) || got[2] != 14 || got[3] != 22 ||
		!bytes.Equal(got[4:36], pub[:]) || int32(binary.LittleEndian.Uint32(got[36:40])) != 48_856_600 ||
		binary.LittleEndian.Uint32(got[48:52]) != 869_525 || string(got[58:]) != "Paris" {
		t.Fatalf("SelfInfo = % X", got)
	}
}

func TestStatusAndErrorResponses(t *testing.T) {
	got, err := MarshalResponse(StatusResponse(ResponseOK))
	if err != nil || !bytes.Equal(got, []byte{byte(ResponseOK)}) {
		t.Fatalf("OK = % X, %v", got, err)
	}
	got, err = MarshalResponse(ErrorResponse{Code: ErrBadState})
	if err != nil || !bytes.Equal(got, []byte{byte(ResponseError), byte(ErrBadState)}) {
		t.Fatalf("error = % X, %v", got, err)
	}
}

func TestEncodedResponseCopiesDurableMailboxPayload(t *testing.T) {
	raw := []byte{byte(ResponseContactMessageV3), 1, 2, 3}
	got, err := MarshalResponse(EncodedResponse{Payload: raw})
	if err != nil || !bytes.Equal(got, raw) {
		t.Fatalf("encoded response = % X, %v", got, err)
	}
	got[0] = 0xff
	if raw[0] != byte(ResponseContactMessageV3) {
		t.Fatal("encoded response aliases durable payload")
	}
	if _, err := MarshalResponse(EncodedResponse{Payload: []byte{byte(PushMessagesWaiting)}}); err == nil {
		t.Fatal("push accepted as synchronous mailbox response")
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
