package meshcore

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"testing"
	"time"
)

func TestTextPlaintextReferenceBytes(t *testing.T) {
	at := time.Unix(0x11223344, 0)
	// Plain: [ts LE][flags=0]["hi"].
	if got := hex.EncodeToString(BuildTextPlaintext(at, TxtTypePlain, "hi")); got != "44332211006869" {
		t.Errorf("plain = %s, want 44332211006869", got)
	}
	// CLI data: the type rides in bits 2+, so flags = 1<<2 = 0x04.
	if got := hex.EncodeToString(BuildTextPlaintext(at, TxtTypeCLIData, "hi")); got != "44332211046869" {
		t.Errorf("cli data = %s, want 44332211046869", got)
	}
	// Explicit CLI command: flags = 3<<2 = 0x0c.
	if got := hex.EncodeToString(BuildTextPlaintext(at, TxtTypeCLICommand, "hi")); got != "443322110c6869" {
		t.Errorf("cli command = %s, want 443322110c6869", got)
	}
}

func TestTextPlaintextRoundTrip(t *testing.T) {
	at := time.Unix(1_700_000_000, 0)
	for _, tc := range []struct {
		typ     uint8
		text    string
		attempt int
	}{
		{TxtTypePlain, "hello world", 0},
		{TxtTypeCLIData, "get status", 2},
		{TxtTypeCLICommand, "region list", 0},
		{TxtTypePlain, "retry me", 7}, // >3: extended attempt tail
		{TxtTypePlain, "", 0},
	} {
		plain := BuildTextPlaintextAttempt(at, tc.typ, tc.text, tc.attempt)
		got, err := ParseTextPlaintext(plain)
		if err != nil {
			t.Fatalf("%+v: %v", tc, err)
		}
		if got.Type != tc.typ || got.Text != tc.text {
			t.Errorf("%+v: got type=%d text=%q", tc, got.Type, got.Text)
		}
		if !got.Timestamp.Equal(at) {
			t.Errorf("%+v: timestamp %v", tc, got.Timestamp)
		}
		if int(got.Attempt) != tc.attempt {
			t.Errorf("%+v: attempt = %d, want %d", tc, got.Attempt, tc.attempt)
		}
	}
}

// A cipher block pads the plaintext with zeros; the text must still end
// at its NUL and no phantom attempt must be read from the padding.
func TestTextPlaintextCipherPadding(t *testing.T) {
	at := time.Unix(1_700_000_000, 0)
	plain := BuildTextPlaintext(at, TxtTypePlain, "hi") // attempt 0, no tail
	padded := make([]byte, len(plain), len(plain)+6)    // simulate block padding
	copy(padded, plain)
	padded = append(padded, 0, 0, 0, 0, 0, 0)
	got, err := ParseTextPlaintext(padded)
	if err != nil {
		t.Fatal(err)
	}
	if got.Text != "hi" || got.Attempt != 0 {
		t.Errorf("padded parse: text=%q attempt=%d", got.Text, got.Attempt)
	}
}

// The ACK the reference expects is computed over timestamp‖flags‖text —
// the message head only, NOT the [0x00][attempt] retransmission tail. So
// the CRC over the head must differ from one taken over head+tail,
// proving the tail is excluded.
func TestTextPlaintextAckCRCExcludesTail(t *testing.T) {
	at := time.Unix(1_700_000_000, 0)
	pub := make([]byte, PubKeySize)
	full := BuildTextPlaintextAttempt(at, TxtTypePlain, "ack me", 5) // head + tail
	headLen := 5 + len("ack me")
	if AckCRC(full[:headLen], pub) == AckCRC(full, pub) {
		t.Error("ACK CRC did not change when the tail was included — tail not excluded")
	}
}

func TestBuildTextAckBodyMatchesReferenceVariants(t *testing.T) {
	plainKey := bytes.Repeat([]byte{0x42}, PubKeySize)
	plain := BuildTextPlaintextAttempt(time.Unix(0x11223344, 0), TxtTypePlain, "hello", 7)
	ack, err := BuildTextAckBody(plain, plainKey)
	if err != nil {
		t.Fatal(err)
	}
	if len(ack) != 6 {
		t.Fatalf("plain ACK length = %d, want 6", len(ack))
	}
	if got, want := binary.LittleEndian.Uint32(ack), AckCRC(plain[:5+len("hello")], plainKey); got != want {
		t.Errorf("plain ACK CRC = %08x, want %08x", got, want)
	}
	if ack[4] != 7 {
		t.Errorf("plain ACK extended attempt = %d, want 7", ack[4])
	}

	signedKey := bytes.Repeat([]byte{0x24}, PubKeySize)
	signed := BuildTextPlaintext(time.Unix(0x55667788, 0), TxtTypeSignedPlain, "")
	signed = append(signed, 1, 2, 3, 4)
	signed = append(signed, "signed"...)
	ack, err = BuildTextAckBody(signed, signedKey)
	if err != nil {
		t.Fatal(err)
	}
	if len(ack) != 4 {
		t.Fatalf("signed ACK length = %d, want 4", len(ack))
	}
	if got, want := binary.LittleEndian.Uint32(ack), AckCRC(signed, signedKey); got != want {
		t.Errorf("signed ACK CRC = %08x, want %08x", got, want)
	}
	parsed, err := ParseTextPlaintext(signed)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(parsed.SignedPrefix, []byte{1, 2, 3, 4}) || parsed.Text != "signed" {
		t.Errorf("signed parse = %+v", parsed)
	}

	cli := BuildTextPlaintext(time.Unix(1, 0), TxtTypeCLIData, "output")
	ack, err = BuildTextAckBody(cli, plainKey)
	if err != nil || ack != nil {
		t.Errorf("CLI ACK = %x, %v; want nil, nil", ack, err)
	}
	// Both CLI subtypes are owed nothing, and neither is a fault: the
	// reference notes "no ack expected" against each in turn.
	cmd := BuildTextPlaintext(time.Unix(1, 0), TxtTypeCLICommand, "cmd")
	if ack, err := BuildTextAckBody(cmd, plainKey); err != nil || ack != nil {
		t.Errorf("CLI command ACK = %x, %v; want nil, nil", ack, err)
	}
	// A subtype nobody defines is still one.
	if _, err := BuildTextAckBody(BuildTextPlaintext(time.Unix(1, 0), 9, "x"), plainKey); !errors.Is(err, ErrBadPayloadType) {
		t.Errorf("unknown subtype ACK error = %v, want ErrBadPayloadType", err)
	}
	if _, err := ParseTextPlaintext(BuildTextPlaintext(time.Unix(1, 0), TxtTypeSignedPlain, "x")); !errors.Is(err, ErrShortFrame) {
		t.Errorf("short signed text error = %v", err)
	}
}

func TestGroupTextRoundTrip(t *testing.T) {
	at := time.Unix(1_700_000_500, 0)
	plain := BuildGroupText(at, "alice", "hey everyone")
	// [ts LE][flags=0]["alice: hey everyone"].
	if got := hex.EncodeToString(plain[:5]); got[8:10] != "00" {
		t.Errorf("group flags byte not zero: %s", got)
	}
	got, err := ParseGroupText(plain)
	if err != nil {
		t.Fatal(err)
	}
	if got.Sender != "alice" || got.Text != "hey everyone" || !got.Timestamp.Equal(at) {
		t.Errorf("got %+v", got)
	}
}

func TestGroupTextRejectsSubtype(t *testing.T) {
	plain := BuildGroupText(time.Unix(1, 0), "a", "b")
	plain[4] = 1 << 2 // a non-plain subtype
	if _, err := ParseGroupText(plain); err == nil {
		t.Error("accepted an unsupported group text subtype")
	}
}

func TestGroupDataReferenceBytesAndRoundTrip(t *testing.T) {
	plain, err := BuildGroupData(0x1234, []byte{1, 2, 3})
	if err != nil {
		t.Fatal(err)
	}
	want := []byte{0x34, 0x12, 3, 1, 2, 3}
	if !bytes.Equal(plain, want) {
		t.Fatalf("group data = % X, want % X", plain, want)
	}

	// Cipher padding is outside the declared application bytes.
	padded := append(append([]byte(nil), plain...), 0, 0, 0)
	got, err := ParseGroupData(padded)
	if err != nil {
		t.Fatal(err)
	}
	if got.Type != 0x1234 || !bytes.Equal(got.Data, []byte{1, 2, 3}) {
		t.Errorf("group data parse = %+v", got)
	}
	padded[3] = 9
	if got.Data[0] != 1 {
		t.Error("parsed group data aliases its input")
	}

	zero, err := BuildGroupData(0, nil)
	if err != nil || !bytes.Equal(zero, []byte{0, 0, 0}) {
		t.Errorf("zero-type empty group data = % X, %v", zero, err)
	}
	if _, err := ParseGroupData([]byte{1, 2}); !errors.Is(err, ErrShortFrame) {
		t.Errorf("short group data error = %v", err)
	}
	if _, err := ParseGroupData([]byte{1, 2, 2, 9}); !errors.Is(err, ErrShortFrame) {
		t.Errorf("truncated group data error = %v", err)
	}
	if _, err := BuildGroupData(1, make([]byte, 256)); !errors.Is(err, ErrPayloadFull) {
		t.Errorf("oversized group data error = %v", err)
	}
}

func TestValidNodeNameMatchesTheReferenceSet(t *testing.T) {
	// AdvertDataParser::isValidName, character for character.
	for _, bad := range []string{"a[b", "a]b", `a\b`, "a:b", "a,b", "a?b", "a*b"} {
		if ValidNodeName(bad) {
			t.Errorf("ValidNodeName(%q) = true", bad)
		}
	}
	// Everything else passes, the empty name included: the reference
	// walks the string and an empty walk refuses nothing.
	for _, good := range []string{"", "Pouet", "FR94VIN Étienne", "a-b_c.d/e", "#1 (main)"} {
		if !ValidNodeName(good) {
			t.Errorf("ValidNodeName(%q) = false", good)
		}
	}
}
