package meshcore

import (
	"bytes"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"testing"
	"time"
)

// The room login is the repeater's plus a cursor: what
// BuildRoomLoginReq seals, ParseRoomLogin reads back, and the cursor
// never lands in the password — which is where AnonPassword, built
// for the repeater's layout, would put it.
func TestRoomLoginRoundTrip(t *testing.T) {
	client, _ := NewLocalIdentity(rand.Reader)
	room, _ := NewLocalIdentity(rand.Reader)
	pkt, secret, err := BuildRoomLoginReq(client, room.PubKey[:], 0x11223344, 0x55667788, "guest")
	if err != nil {
		t.Fatal(err)
	}
	anon, _ := ParseAnonDatagram(pkt.Payload)
	plain, err := anon.Open(secret)
	if err != nil {
		t.Fatal(err)
	}
	login, err := ParseRoomLogin(plain)
	if err != nil {
		t.Fatal(err)
	}
	if login.Timestamp != 0x11223344 || login.SyncSince != 0x55667788 || login.Password != "guest" {
		t.Fatalf("room login = %+v", login)
	}
	// The repeater's reader misplaces the cursor: the four bytes it
	// hands back as the password's head are the cursor's.
	if _, pw, _ := AnonPassword(plain); pw == "guest" {
		t.Error("AnonPassword read a room login as a repeater's")
	}
	// A blank password is a whole login too — the reference forces a
	// terminator past the end, so eight bytes is a complete one.
	blank, err := ParseRoomLogin([]byte{1, 0, 0, 0, 2, 0, 0, 0})
	if err != nil || blank.Password != "" || blank.SyncSince != 2 {
		t.Fatalf("blank login = %+v, %v", blank, err)
	}
	if _, err := ParseRoomLogin([]byte{1, 0, 0, 0, 2, 0, 0}); !errors.Is(err, ErrShortFrame) {
		t.Errorf("seven bytes parsed: %v", err)
	}
}

// Both ends hash the same nine bytes for a keep-alive's ACK, the
// cursor read as zeros when the request did not carry one — the
// reference server zero-fills the slot before hashing for exactly
// that reason.
func TestKeepAliveAckMatchesBothEnds(t *testing.T) {
	key := bytes.Repeat([]byte{0x42}, PubKeySize)
	full := FrameAdmin(0x11223344, FrameKeepAliveRequest(0x55667788))
	if len(full) != keepAlivePlainLen {
		t.Fatalf("a keep-alive with a cursor is %d bytes, want %d", len(full), keepAlivePlainLen)
	}
	got, err := KeepAliveAckCRC(full, key)
	if err != nil || got != AckCRC(full, key) {
		t.Fatalf("full request CRC = %08x, %v", got, err)
	}
	// Without a cursor — five bytes on the wire — the hash covers the
	// nine the server pretends it got.
	short := FrameAdmin(0x11223344, []byte{ReqKeepAlive})
	want := AckCRC(append(bytes.Clone(short), 0, 0, 0, 0), key)
	if got, err := KeepAliveAckCRC(short, key); err != nil || got != want {
		t.Fatalf("short request CRC = %08x, want %08x (%v)", got, want, err)
	}
	// A partial cursor is zero-filled whole, as the reference does,
	// not hashed as the bytes that happened to arrive.
	partial := append(bytes.Clone(short), 0xAA, 0xBB)
	if got, _ := KeepAliveAckCRC(partial, key); got != want {
		t.Errorf("a partial cursor was hashed as sent")
	}
	if _, err := KeepAliveAckCRC([]byte{1, 2, 3, 4}, key); !errors.Is(err, ErrShortFrame) {
		t.Errorf("a tag alone hashed: %v", err)
	}

	// The server reads the cursor out of the body after the tag.
	if since, err := ParseKeepAliveRequest(full[AdminTagSize:]); err != nil || since != 0x55667788 {
		t.Errorf("cursor = %#x, %v", since, err)
	}
	if since, err := ParseKeepAliveRequest(short[AdminTagSize:]); err != nil || since != 0 {
		t.Errorf("absent cursor = %#x, %v", since, err)
	}
	if _, err := ParseKeepAliveRequest([]byte{ReqGetStatus, 0, 0, 0, 0}); !errors.Is(err, ErrBadPayloadType) {
		t.Errorf("a status request parsed as a keep-alive: %v", err)
	}

	// The answer is the CRC and a fifth byte, the one ACK that has one.
	ack := FrameKeepAliveAck(got, 7)
	if len(ack) != 5 || ack[4] != 7 || binary.LittleEndian.Uint32(ack) != got {
		t.Fatalf("keep-alive ack = % X", ack)
	}
	crc, unsynced, err := ParseKeepAliveAck(ack)
	if err != nil || crc != got || unsynced != 7 {
		t.Errorf("parsed ack = %08x %d %v", crc, unsynced, err)
	}
	// A repeater's four-byte ACK still reads, with nothing to count.
	if _, unsynced, err := ParseKeepAliveAck(ack[:4]); err != nil || unsynced != 0 {
		t.Errorf("four-byte ack = %d %v", unsynced, err)
	}
	// And it wraps as an ordinary ACK packet.
	if pkt, err := BuildAck(ack); err != nil || pkt.PayloadType() != PayloadTypeAck || len(pkt.Payload) != 5 {
		t.Errorf("ack packet = %+v, %v", pkt, err)
	}
}

// The room's stats share the repeater's first forty-eight bytes and
// end in post counters where the repeater counts receive airtime.
func TestRoomStatsReferenceLayout(t *testing.T) {
	s := RoomStats{
		BattMilliVolts: 3700, TxQueueLen: 2, NoiseFloor: -104, LastRSSI: -87,
		PacketsRecv: 1000, PacketsSent: 200, TxAirtimeSecs: 30, UptimeSecs: 86400,
		SentFlood: 150, SentDirect: 50, RecvFlood: 800, RecvDirect: 200,
		ErrEvents: 3, LastSNR: 7.25, DirectDups: 4, FloodDups: 9,
		Posted: 21, PostPushes: 63,
	}
	b := s.AppendTo(nil)
	if len(b) != RoomStatsLen {
		t.Fatalf("packed %d bytes, want %d", len(b), RoomStatsLen)
	}
	// The repeater's struct, same values, agrees byte for byte up to
	// where the two diverge.
	r := RepeaterStats{
		BattMilliVolts: 3700, TxQueueLen: 2, NoiseFloor: -104, LastRSSI: -87,
		PacketsRecv: 1000, PacketsSent: 200, TxAirtimeSecs: 30, UptimeSecs: 86400,
		SentFlood: 150, SentDirect: 50, RecvFlood: 800, RecvDirect: 200,
		ErrEvents: 3, LastSNR: 7.25, DirectDups: 4, FloodDups: 9,
	}
	if !bytes.Equal(b[:48], r.AppendTo(nil)[:48]) {
		t.Error("the shared prefix diverged from the repeater's")
	}
	if binary.LittleEndian.Uint16(b[48:]) != 21 || binary.LittleEndian.Uint16(b[50:]) != 63 {
		t.Errorf("post counters at 48/50 = % X", b[48:])
	}
	got, err := ParseRoomStats(b)
	if err != nil || *got != s {
		t.Fatalf("round trip = %+v, %v", got, err)
	}
	if _, err := ParseRoomStats(b[:RoomStatsLen-1]); !errors.Is(err, ErrShortFrame) {
		t.Errorf("short stats parsed: %v", err)
	}
}

func TestAccessListRoundTrip(t *testing.T) {
	// The request: type and two reserved zeros, which the server
	// insists on.
	req := FrameAccessListRequest()
	if !bytes.Equal(req, []byte{ReqGetAccessList, 0, 0}) {
		t.Fatalf("request = % X", req)
	}
	if err := ParseAccessListRequest(req); err != nil {
		t.Fatal(err)
	}
	if err := ParseAccessListRequest([]byte{ReqGetAccessList, 1, 0}); !errors.Is(err, ErrUnknownVersion) {
		t.Errorf("reserved byte accepted: %v", err)
	}
	if err := ParseAccessListRequest([]byte{ReqGetStatus, 0, 0}); !errors.Is(err, ErrBadPayloadType) {
		t.Errorf("a status request passed: %v", err)
	}

	entries := []AccessEntry{
		{PubKeyPrefix: [6]byte{1, 2, 3, 4, 5, 6}, Permissions: PermAdmin},
		{PubKeyPrefix: [6]byte{7, 8, 9, 10, 11, 12}, Permissions: PermReadWrite | 0x10},
	}
	body := FrameAccessList(entries)
	want := []byte{1, 2, 3, 4, 5, 6, 3, 7, 8, 9, 10, 11, 12, 0x12}
	if !bytes.Equal(body, want) {
		t.Fatalf("body = % X, want % X", body, want)
	}
	// Read back through the cipher's padding: the zero row ends it.
	got := ParseAccessList(append(bytes.Clone(body), 0, 0, 0, 0, 0, 0, 0, 0, 0, 0))
	if len(got) != 2 || got[0] != entries[0] || got[1] != entries[1] {
		t.Fatalf("parsed = %+v", got)
	}
	// A trailing partial row is padding too, not a member.
	if got := ParseAccessList(append(bytes.Clone(body), 0xFF, 0xFF)); len(got) != 2 {
		t.Errorf("a partial row was read: %+v", got)
	}
	// More members than a response seals: the frame stops where the
	// budget does, never past it.
	many := make([]AccessEntry, 40)
	for i := range many {
		many[i] = AccessEntry{PubKeyPrefix: [6]byte{byte(i + 1)}, Permissions: PermAdmin}
	}
	packed := FrameAccessList(many)
	if len(packed) > ResponseBodyBudget() || len(packed)%accessEntryLen != 0 {
		t.Fatalf("%d bytes packed against a %d budget", len(packed), ResponseBodyBudget())
	}
	if len(ParseAccessList(packed)) != ResponseBodyBudget()/accessEntryLen {
		t.Errorf("packed %d rows", len(ParseAccessList(packed)))
	}
}

// A pushed post is signed-plain text: the reference's bytes, read back
// by the parser that already understood them, and acknowledged over
// the whole plaintext.
func TestSignedTextPlaintextReferenceBytes(t *testing.T) {
	at := time.Unix(0x11223344, 0)
	plain, err := BuildSignedTextPlaintext(at, []byte{9, 8, 7, 6}, "hi", 2)
	if err != nil {
		t.Fatal(err)
	}
	// [ts LE][flags = 2<<2 | attempt 2 = 0x0A][author prefix]["hi"], no terminator.
	want := []byte{0x44, 0x33, 0x22, 0x11, 0x0A, 9, 8, 7, 6, 'h', 'i'}
	if !bytes.Equal(plain, want) {
		t.Fatalf("signed text = % X, want % X", plain, want)
	}
	got, err := ParseTextPlaintext(plain)
	if err != nil {
		t.Fatal(err)
	}
	if got.Type != TxtTypeSignedPlain || got.Attempt != 2 || got.Text != "hi" ||
		!bytes.Equal(got.SignedPrefix, []byte{9, 8, 7, 6}) || !got.Timestamp.Equal(at) {
		t.Fatalf("round trip = %+v", got)
	}
	// The attempt is two bits, as the reference draws it.
	wrapped, _ := BuildSignedTextPlaintext(at, []byte{9, 8, 7, 6}, "hi", 6)
	if wrapped[4] != 0x0A {
		t.Errorf("attempt 6 packed as %#02x, want the low two bits", wrapped[4])
	}
	// The ACK a client owes it is the four-byte CRC over the whole
	// plaintext, under the receiver's key — what BuildTextAckBody
	// already knew, now fed by a builder rather than a hand splice.
	key := bytes.Repeat([]byte{0x24}, PubKeySize)
	ack, err := BuildTextAckBody(plain, key)
	if err != nil || len(ack) != 4 || binary.LittleEndian.Uint32(ack) != AckCRC(plain, key) {
		t.Errorf("signed ack = % X, %v", ack, err)
	}
	if _, err := BuildSignedTextPlaintext(at, []byte{9, 8, 7}, "hi", 0); !errors.Is(err, ErrBadKeyPrefix) {
		t.Errorf("a three-byte prefix built: %v", err)
	}
}

func TestRolesAndFilters(t *testing.T) {
	if Role(0x13) != PermAdmin || Role(0x10) != PermGuest || Role(PermReadWrite) != PermReadWrite {
		t.Error("the role mask bent")
	}
	if !RoomFilter().Includes(AdvTypeRoom) || RoomFilter().Includes(AdvTypeRepeater) {
		t.Error("RoomFilter matches the wrong type")
	}
}

func TestMultiAckRoundTrip(t *testing.T) {
	crc := []byte{0xDE, 0xAD, 0xBE, 0xEF}
	pkt, err := BuildMultiAck(crc, 2)
	if err != nil {
		t.Fatal(err)
	}
	got, remaining, err := ParseMultiAck(pkt.Payload)
	if err != nil || got != binary.LittleEndian.Uint32(crc) || remaining != 2 {
		t.Fatalf("multi-ack = %08x %d %v", got, remaining, err)
	}
	// A MULTIPART around anything else is the wrong payload, said so.
	if _, _, err := ParseMultiAck([]byte{2<<4 | byte(PayloadTypeTxtMsg), 1, 2, 3, 4}); !errors.Is(err, ErrBadPayloadType) {
		t.Errorf("a wrapped text parsed as an ack: %v", err)
	}
	if _, _, err := ParseMultiAck([]byte{byte(PayloadTypeAck), 1, 2}); !errors.Is(err, ErrShortFrame) {
		t.Errorf("a short ack parsed: %v", err)
	}
}

// The room's login reply marks a guest in the legacy role byte — the
// reference room writes 2 where a repeater writes 0 — and a client
// reads either mark back without mistaking one for the other.
func TestTheLoginReplyMarksGuestsTheRoomsWay(t *testing.T) {
	for _, c := range []struct {
		name  string
		reply LoginReply
		mark  byte
	}{
		{"admin", LoginReply{IsAdmin: true, Permissions: PermAdmin}, 1},
		{"guest", LoginReply{Guest: true, Permissions: 0}, 2},
		{"member", LoginReply{Permissions: PermReadWrite}, 0},
		{"admin outranks the guest mark", LoginReply{IsAdmin: true, Guest: true, Permissions: PermAdmin}, 1},
	} {
		body, err := FrameLoginReply(c.reply)
		if err != nil {
			t.Fatal(err)
		}
		if body[6] != c.mark {
			t.Errorf("%s: role byte %d, want %d", c.name, body[6], c.mark)
		}
		back, err := ParseLoginReply(body)
		if err != nil || back.IsAdmin != (c.mark == 1) || back.Guest != (c.mark == 2) {
			t.Errorf("%s: parsed %+v, %v", c.name, back, err)
		}
	}
}
