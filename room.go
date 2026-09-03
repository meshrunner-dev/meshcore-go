package meshcore

// What a room server speaks that a repeater does not. The two share
// their login reply, their sessions and their admin grammar — the
// reference builds both on one ClientACL and one CommonCLI — and
// differ in three exchanges: a login that carries the client's sync
// cursor, a status block that ends in post counters, and the access
// list an admin may ask for. The posts themselves ride signed-plain
// text (BuildSignedTextPlaintext) and the keep-alive answers with a
// count (FrameKeepAliveAck); this file holds the rest.

import (
	"encoding/binary"
	"fmt"
)

// RoomLogin is the decrypted content of a room server's ANON_REQ: the
// client's clock, the room-clock timestamp of the newest post it
// already holds, and the password it offers. A blank password is a
// returning member asking to be recognised by its key alone. The room
// variant differs from a repeater's login by exactly the cursor, which
// is why AnonPassword, applied to one, reads four cursor bytes as the
// start of the word.
type RoomLogin struct {
	Timestamp uint32
	SyncSince uint32
	Password  string
}

// roomLoginMinLen is the tag and the cursor: a password may be absent
// altogether, the reference forcing a terminator past the end.
const roomLoginMinLen = 8

// ParseRoomLogin decodes what BuildRoomLoginReq sealed, once opened.
// The password stops at its terminator: the cipher pads past it.
//
// Reference: simple_room_server onAnonDataRecv.
func ParseRoomLogin(plain []byte) (*RoomLogin, error) {
	if len(plain) < roomLoginMinLen {
		return nil, ErrShortFrame
	}
	return &RoomLogin{
		Timestamp: binary.LittleEndian.Uint32(plain),
		SyncSince: binary.LittleEndian.Uint32(plain[4:]),
		Password:  CString(plain[roomLoginMinLen:]),
	}, nil
}

// RoomStats is a room server's own tally, the reference's ServerStats
// field for field. The first forty-eight bytes are the repeater's
// (RepeaterStats up to its duplicate counts); where the repeater goes
// on to receive airtime and errors, the room counts posts.
type RoomStats struct {
	BattMilliVolts uint16
	TxQueueLen     uint16
	NoiseFloor     int16
	LastRSSI       int16
	PacketsRecv    uint32
	PacketsSent    uint32
	TxAirtimeSecs  uint32
	UptimeSecs     uint32
	SentFlood      uint32
	SentDirect     uint32
	RecvFlood      uint32
	RecvDirect     uint32
	ErrEvents      uint16
	// LastSNR is carried in quarter dB over two bytes, as the
	// repeater's is.
	LastSNR    float64
	DirectDups uint16
	FloodDups  uint16
	// Posted counts posts stored since the room came up, PostPushes
	// the deliveries attempted — retries included.
	Posted     uint16
	PostPushes uint16
}

// RoomStatsLen is the packed length the reference's struct occupies.
const RoomStatsLen = 52

// AppendTo packs the statistics in the reference's order — its C
// struct's memory layout, every field aligned to its own width. The
// first forty-eight bytes are laid out again rather than shared with
// the repeater's: each struct stays a flat literal whose field names
// map one to one onto the reference's, which is what a reader checks.
//
//nolint:dupl // the repeater's prefix, deliberately repeated
func (s RoomStats) AppendTo(b []byte) []byte {
	u16 := func(v uint16) { b = binary.LittleEndian.AppendUint16(b, v) }
	u32 := func(v uint32) { b = binary.LittleEndian.AppendUint32(b, v) }
	u16(s.BattMilliVolts)
	u16(s.TxQueueLen)
	u16(uint16(s.NoiseFloor))
	u16(uint16(s.LastRSSI))
	u32(s.PacketsRecv)
	u32(s.PacketsSent)
	u32(s.TxAirtimeSecs)
	u32(s.UptimeSecs)
	u32(s.SentFlood)
	u32(s.SentDirect)
	u32(s.RecvFlood)
	u32(s.RecvDirect)
	u16(s.ErrEvents)
	u16(uint16(int16(s.LastSNR * 4)))
	u16(s.DirectDups)
	u16(s.FloodDups)
	u16(s.Posted)
	u16(s.PostPushes)
	return b
}

// ParseRoomStats decodes them, for a client reading a room's status.
func ParseRoomStats(b []byte) (*RoomStats, error) {
	if len(b) < RoomStatsLen {
		return nil, ErrShortFrame
	}
	u16 := func(off int) uint16 { return binary.LittleEndian.Uint16(b[off:]) }
	u32 := func(off int) uint32 { return binary.LittleEndian.Uint32(b[off:]) }
	return &RoomStats{
		BattMilliVolts: u16(0),
		TxQueueLen:     u16(2),
		NoiseFloor:     int16(u16(4)),
		LastRSSI:       int16(u16(6)),
		PacketsRecv:    u32(8),
		PacketsSent:    u32(12),
		TxAirtimeSecs:  u32(16),
		UptimeSecs:     u32(20),
		SentFlood:      u32(24),
		SentDirect:     u32(28),
		RecvFlood:      u32(32),
		RecvDirect:     u32(36),
		ErrEvents:      u16(40),
		LastSNR:        float64(int16(u16(42))) / 4,
		DirectDups:     u16(44),
		FloodDups:      u16(46),
		Posted:         u16(48),
		PostPushes:     u16(50),
	}, nil
}

// AccessKeyPrefixSize is how much of a member's key an access-list
// row carries: enough to tell members apart, not enough to address
// one.
const AccessKeyPrefixSize = 6

// accessEntryLen is one row: the key prefix and the permission byte.
const accessEntryLen = AccessKeyPrefixSize + 1

// AccessEntry is one row of a server's access list.
type AccessEntry struct {
	PubKeyPrefix [AccessKeyPrefixSize]byte
	Permissions  uint8
}

// FrameAccessListRequest builds the body an admin asks for the list
// with: the type and two reserved bytes the reference insists are
// zero.
func FrameAccessListRequest() []byte {
	return []byte{ReqGetAccessList, 0, 0}
}

// ParseAccessListRequest checks one on the server side. The reference
// answers nothing to a request whose reserved bytes are set — they are
// where a future query parameter would go, and a server that does not
// speak that dialect must not guess at it.
func ParseAccessListRequest(body []byte) error {
	if len(body) < 3 {
		return ErrShortFrame
	}
	if body[0] != ReqGetAccessList {
		return fmt.Errorf("%w: request %#02x is not an access-list query", ErrBadPayloadType, body[0])
	}
	if body[1] != 0 || body[2] != 0 {
		return fmt.Errorf("%w: access-list reserved bytes %#02x %#02x", ErrUnknownVersion, body[1], body[2])
	}
	return nil
}

// FrameAccessList packs as many rows as one response body carries,
// and no more: a reply that promised rows it could not seal would
// never be sent at all. The reference lists admins alone; which rows
// to offer is the caller's policy, this only lays them out.
func FrameAccessList(entries []AccessEntry) []byte {
	budget := ResponseBodyBudget() / accessEntryLen
	if len(entries) > budget {
		entries = entries[:budget]
	}
	out := make([]byte, 0, len(entries)*accessEntryLen)
	for _, e := range entries {
		out = append(out, e.PubKeyPrefix[:]...)
		out = append(out, e.Permissions)
	}
	return out
}

// ParseAccessList reads the rows out of a reply body. The cipher pads
// the body with zeros, and the wire carries no count, so the list ends
// at the first row that is all zeros — a key prefix of six zero bytes
// with the guest role, which no server persists — or at the last whole
// row.
func ParseAccessList(body []byte) []AccessEntry {
	var out []AccessEntry
	for len(body) >= accessEntryLen {
		var e AccessEntry
		copy(e.PubKeyPrefix[:], body)
		e.Permissions = body[AccessKeyPrefixSize]
		if e == (AccessEntry{}) {
			break
		}
		out = append(out, e)
		body = body[accessEntryLen:]
	}
	return out
}
