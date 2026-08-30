package meshcore

import (
	"bytes"
	"errors"
	"testing"
)

func TestAnonRequestRoundTrip(t *testing.T) {
	path := []byte{0xAA, 0xBB}
	plain, err := FrameAnonRequest(0x11223344, AnonReqScopes, 2, path)
	if err != nil {
		t.Fatalf("frame: %v", err)
	}
	// The layout the reference reads: timestamp, type, then
	// {reply-path-len}{reply-path}.
	want := []byte{0x44, 0x33, 0x22, 0x11, AnonReqScopes, 2, 0xAA, 0xBB}
	if !bytes.Equal(plain, want) {
		t.Fatalf("layout: got %x want %x", plain, want)
	}
	r, err := ParseAnonRequest(plain)
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	if r.Timestamp != 0x11223344 || r.Kind != AnonReqScopes || r.PathLen != 2 ||
		!bytes.Equal(r.Path, path) {
		t.Fatalf("round trip: %+v", r)
	}
}

func TestAnonRequestLoginBytes(t *testing.T) {
	// The type byte and the first byte of a password share one
	// position; zero and anything printable mean a login.
	for _, b := range []byte{0, ' ', 'h', 0xFF} {
		if _, err := FrameAnonRequest(1, b, 0, nil); err == nil {
			t.Errorf("frame accepted login byte %#02x as a question", b)
		}
		plain := append([]byte{1, 0, 0, 0, b}, "unter\x00"...)
		if _, err := ParseAnonRequest(plain); !errors.Is(err, ErrIsLogin) {
			t.Errorf("parse %#02x: %v", b, err)
		}
	}
	ts, pw, err := AnonPassword(append([]byte{1, 0, 0, 0}, "hunter2\x00pad"...))
	if err != nil || ts != 1 || pw != "hunter2" {
		t.Fatalf("password: %d %q %v", ts, pw, err)
	}
}

func TestAnonRequestBadReplyPath(t *testing.T) {
	// A descriptor claiming two hops with nothing behind it.
	if _, err := ParseAnonRequest([]byte{1, 0, 0, 0, AnonReqOwner, 2}); !errors.Is(err, ErrBadReplyPath) {
		t.Fatalf("short path accepted: %v", err)
	}
	// The reserved four-byte hash width.
	if _, err := FrameAnonRequest(1, AnonReqOwner, 3<<6|1, []byte{1, 2, 3, 4}); !errors.Is(err, ErrBadReplyPath) {
		t.Fatalf("reserved hash width accepted: %v", err)
	}
}

func TestAnonReplyRoundTrip(t *testing.T) {
	// The tag belongs to the frame around this, so a round trip goes
	// through the admin frame the reply travels in.
	framed := FrameAdmin(7, FrameAnonReply(1700000000, "*,eu,fr-91"))
	tag, body, err := UnframeAdmin(framed)
	if err != nil || tag != 7 {
		t.Fatalf("unframe: %d %v", tag, err)
	}
	r, err := ParseAnonReply(body)
	if err != nil || r.Clock != 1700000000 || r.Text != "*,eu,fr-91" {
		t.Fatalf("round trip: %+v %v", r, err)
	}
	// The cipher pads past the terminator; the reader must stop at it.
	padded, err := ParseAnonReply(append(body, 0, 0xDE, 0xAD))
	if err != nil || padded.Text != "*,eu,fr-91" {
		t.Fatalf("padding leaked: %+v %v", padded, err)
	}
	names := ScopeNames(r.Text)
	if len(names) != 3 || names[0] != "*" || names[2] != "fr-91" {
		t.Fatalf("names: %q", names)
	}
}

func TestLoginReply(t *testing.T) {
	body, err := FrameLoginReply(LoginReply{
		Clock: 1700000000, Result: LoginOK, IsAdmin: true,
		Permissions: 0x02, FirmwareLevel: 3,
	})
	if err != nil {
		t.Fatalf("frame: %v", err)
	}
	if len(body) != loginReplyLen {
		t.Fatalf("length %d", len(body))
	}
	r, err := ParseLoginReply(body)
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	if r.Clock != 1700000000 || r.Result != LoginOK || !r.IsAdmin ||
		r.Permissions != 0x02 || r.FirmwareLevel != 3 {
		t.Fatalf("round trip: %+v", r)
	}
	// The blob exists so two identical logins do not hash alike.
	other, _ := FrameLoginReply(LoginReply{Clock: 1700000000, IsAdmin: true,
		Permissions: 0x02, FirmwareLevel: 3})
	if bytes.Equal(body[8:12], other[8:12]) {
		t.Error("uniqueness blob repeated")
	}
}

func TestCompanionRequestBodies(t *testing.T) {
	keepAlive := FrameKeepAliveRequest(0x11223344)
	if !bytes.Equal(keepAlive, []byte{ReqKeepAlive, 0x44, 0x33, 0x22, 0x11}) {
		t.Fatalf("keep alive = % X", keepAlive)
	}
	telemetry, err := FrameTelemetryRequest(0xfe)
	if err != nil {
		t.Fatal(err)
	}
	if len(telemetry) != 9 || !bytes.Equal(telemetry[:5], []byte{ReqGetTelemetry, 0xfe, 0, 0, 0}) {
		t.Fatalf("telemetry request = % X", telemetry)
	}
	status, err := FrameStatusRequest()
	if err != nil {
		t.Fatal(err)
	}
	if len(status) != 9 || !bytes.Equal(status[:5], []byte{ReqGetStatus, 0, 0, 0, 0}) {
		t.Fatalf("status request = % X", status)
	}
}

func TestRepeaterStatsRoundTrip(t *testing.T) {
	s := RepeaterStats{
		BattMilliVolts: 3700, TxQueueLen: 2, NoiseFloor: -119, LastRSSI: -92,
		PacketsRecv: 1000, PacketsSent: 500, TxAirtimeSecs: 60, UptimeSecs: 86400,
		SentFlood: 300, SentDirect: 200, RecvFlood: 700, RecvDirect: 300,
		ErrEvents: 1, LastSNR: -3.25, DirectDups: 4, FloodDups: 9,
		RxAirtimeSecs: 120, RecvErrors: 3,
	}
	b := s.AppendTo(nil)
	if len(b) != RepeaterStatsLen {
		t.Fatalf("length %d, the reference struct is %d", len(b), RepeaterStatsLen)
	}
	got, err := ParseRepeaterStats(b)
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	if *got != s {
		t.Fatalf("round trip:\n got %+v\nwant %+v", *got, s)
	}
	// Field offsets, pinned against the reference's struct order.
	for _, c := range []struct {
		off  int
		want byte
	}{
		{0, 3700 & 0xFF}, {4, 0x89}, // noise floor -119, low byte
		{8, 1000 & 0xFF}, {20, 0x80}, // uptime 86400, low byte
		{40, 1}, {42, 0xF3}, // last SNR -13 in quarter dB
		{48, 120}, {52, 3},
	} {
		if b[c.off] != c.want {
			t.Errorf("offset %d: got %#02x want %#02x", c.off, b[c.off], c.want)
		}
	}
	if _, err := ParseRepeaterStats(b[:RepeaterStatsLen-1]); !errors.Is(err, ErrShortFrame) {
		t.Errorf("truncated stats accepted: %v", err)
	}
}

func TestNeighboursRoundTrip(t *testing.T) {
	q, err := FrameNeighboursQuery(NeighboursQuery{
		Count: 8, Offset: 2, OrderBy: NeighboursStrongestFirst, PrefixLen: 6,
	})
	if err != nil {
		t.Fatalf("frame query: %v", err)
	}
	if q[0] != ReqGetNeighbours || len(q) != 11 {
		t.Fatalf("query layout: %x", q)
	}
	gotQ, err := ParseNeighboursQuery(q)
	if err != nil {
		t.Fatalf("parse query: %v", err)
	}
	if gotQ.Count != 8 || gotQ.Offset != 2 ||
		gotQ.OrderBy != NeighboursStrongestFirst || gotQ.PrefixLen != 6 {
		t.Fatalf("query round trip: %+v", gotQ)
	}

	entries := []NeighbourEntry{
		{PubKeyPrefix: []byte{1, 2, 3, 4, 5, 6}, HeardSecsAgo: 42, SNR: 12.5},
		{PubKeyPrefix: []byte{9, 8, 7, 6, 5, 4}, HeardSecsAgo: 3600, SNR: -2.25},
	}
	body := FrameNeighbours(17, entries)
	r, err := ParseNeighbours(body, 6)
	if err != nil {
		t.Fatalf("parse reply: %v", err)
	}
	if r.Total != 17 || len(r.Entries) != 2 {
		t.Fatalf("reply: %+v", r)
	}
	for i, want := range entries {
		got := r.Entries[i]
		if !bytes.Equal(got.PubKeyPrefix, want.PubKeyPrefix) ||
			got.HeardSecsAgo != want.HeardSecsAgo || got.SNR != want.SNR {
			t.Errorf("entry %d: %+v", i, got)
		}
	}
}

func TestNeighboursReplyStopsAtBufferBound(t *testing.T) {
	// A reply that claimed more rows than it carried would strand its
	// reader; the count written must be the count that fit.
	many := make([]NeighbourEntry, 0, 40)
	for i := range 40 {
		many = append(many, NeighbourEntry{
			PubKeyPrefix: []byte{byte(i), 0, 0, 0, 0, 0}, HeardSecsAgo: uint32(i),
		})
	}
	body := FrameNeighbours(len(many), many)
	if len(body)-4 > NeighboursMaxBody {
		t.Fatalf("body %d exceeds the reference's results buffer", len(body)-4)
	}
	r, err := ParseNeighbours(body, 6)
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	if r.Total != 40 || len(r.Entries) != 11 {
		t.Fatalf("total %d, carried %d", r.Total, len(r.Entries))
	}
}

func TestNeighboursQueryRejects(t *testing.T) {
	if _, err := ParseNeighboursQuery([]byte{ReqGetNeighbours, 1, 0, 0, 0, 0, 6}); err == nil {
		t.Error("unknown query version accepted")
	}
	if _, err := ParseNeighboursQuery([]byte{ReqGetNeighbours, 0}); !errors.Is(err, ErrShortFrame) {
		t.Error("short query accepted")
	}
	// An over-wide prefix is clamped, as the reference clamps it.
	q, err := ParseNeighboursQuery([]byte{ReqGetNeighbours, 0, 1, 0, 0, 0, 200})
	if err != nil || int(q.PrefixLen) != PubKeySize {
		t.Fatalf("prefix clamp: %+v %v", q, err)
	}
	if _, err := ParseNeighbours([]byte{1, 0, 1, 0}, 0); err == nil {
		t.Error("reply parsed without the key width that was asked for")
	}
}
