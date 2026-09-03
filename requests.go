package meshcore

// The vocabulary of what a node asks another and what comes back.
//
// The envelopes live in admin.go and payloads.go; this is what rides
// inside them. Two families share one shape: the anonymous questions
// a stranger may put to any node, and the authenticated ones a
// logged-in client may put to a server. Both answer with the asker's
// own timestamp echoed as a tag, so a companion can match answers to
// questions it has several of in flight.

import (
	"bytes"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"strings"
)

// The anonymous questions, which need no session. The reference calls
// the first one REGIONS; this library says scope for the agreement and
// keeps region for a radio band.
const (
	AnonReqScopes uint8 = 0x01
	AnonReqOwner  uint8 = 0x02
	AnonReqClock  uint8 = 0x03
)

// The authenticated questions, which need one.
const (
	ReqGetStatus     uint8 = 0x01
	ReqKeepAlive     uint8 = 0x02
	ReqGetTelemetry  uint8 = 0x03
	ReqGetAccessList uint8 = 0x05
	ReqGetNeighbours uint8 = 0x06
	ReqGetOwnerInfo  uint8 = 0x07
)

// LoginOK is the verdict byte a successful login reply opens with.
const LoginOK uint8 = 0

var (
	// ErrIsLogin marks an anonymous request that is a password
	// attempt rather than one of the typed questions. The two share
	// one byte position, and the reference tells them apart the same
	// way: a type byte below space is a type, anything else is text.
	ErrIsLogin = errors.New("meshcore: anonymous request is a login attempt")
	// ErrBadReplyPath marks a reply path whose descriptor does not
	// describe the bytes behind it.
	ErrBadReplyPath = errors.New("meshcore: reply path encoding invalid")
	// ErrUnknownVersion marks a request whose version byte names a
	// dialect this library does not speak.
	ErrUnknownVersion = errors.New("meshcore: request version unknown")
	// ErrBadKeyPrefix marks a key width outside what a public key has
	// to give.
	ErrBadKeyPrefix = errors.New("meshcore: invalid public key prefix width")
)

// AnonRequest is the decrypted content of a typed anonymous question:
// when it was asked, what it asks, and the route home it supplies.
type AnonRequest struct {
	Timestamp uint32
	Kind      uint8
	// PathLen is the reference's path descriptor — hop count in the
	// low six bits, hash width in the top two — and Path the bytes it
	// describes. A supplied path of zero hops is not the same as no
	// path: it names the asker as adjacent.
	PathLen uint8
	Path    []byte
}

// FrameAnonRequest builds the plaintext of a typed anonymous
// question. The reply path is the route the answer should take home;
// an empty one asks for a zero-hop answer.
func FrameAnonRequest(timestamp uint32, kind uint8, pathLen uint8, path []byte) ([]byte, error) {
	if kind == 0 || kind >= ' ' {
		return nil, fmt.Errorf("%w: %#02x is a password byte, not a question", ErrIsLogin, kind)
	}
	if !ValidPathLen(pathLen) || pathBytes(pathLen) != len(path) {
		return nil, ErrBadReplyPath
	}
	out := make([]byte, 4, 6+len(path))
	binary.LittleEndian.PutUint32(out, timestamp)
	out = append(out, kind, pathLen)
	return append(out, path...), nil
}

// ParseAnonRequest decodes one. A password attempt returns ErrIsLogin,
// which is a verdict about the request rather than a fault in it.
func ParseAnonRequest(plain []byte) (*AnonRequest, error) {
	if len(plain) < 5 {
		return nil, ErrShortFrame
	}
	kind := plain[4]
	if kind == 0 || kind >= ' ' {
		return nil, ErrIsLogin
	}
	r := &AnonRequest{Timestamp: binary.LittleEndian.Uint32(plain), Kind: kind}
	body := plain[5:]
	if len(body) == 0 {
		return r, nil // no route home supplied
	}
	if !ValidPathLen(body[0]) || len(body) < 1+pathBytes(body[0]) {
		return nil, ErrBadReplyPath
	}
	r.PathLen = body[0]
	r.Path = bytes.Clone(body[1 : 1+pathBytes(body[0])])
	return r, nil
}

// AnonPassword reads the password out of a login attempt: the text
// after the timestamp, up to its terminator.
func AnonPassword(plain []byte) (uint32, string, error) {
	if len(plain) < 5 {
		return 0, "", ErrShortFrame
	}
	return binary.LittleEndian.Uint32(plain), CString(plain[4:]), nil
}

// FrameAnonReply builds what every anonymous answer says under the
// tag: this node's clock, for an easy sync and for packet-hash
// uniqueness, then whatever the question asked for. A clock question's
// answer is the clock alone. The tag itself belongs to the frame
// around this — BuildResponse and FrameAdmin supply it.
func FrameAnonReply(clock uint32, text string) []byte {
	out := make([]byte, 4, 4+len(text))
	binary.LittleEndian.PutUint32(out, clock)
	return append(out, text...)
}

// AnonReply is a decoded anonymous answer: the answering node's
// clock, and the text the question asked for — empty for a clock
// question.
type AnonReply struct {
	Clock uint32
	Text  string
}

// ParseAnonReply decodes what FrameAnonReply built, from the body
// UnframeAdmin hands back. The text stops at its terminator: the
// block cipher pads past it, and reading to the end would hand the
// caller the padding.
func ParseAnonReply(body []byte) (*AnonReply, error) {
	if len(body) < 4 {
		return nil, ErrShortFrame
	}
	return &AnonReply{
		Clock: binary.LittleEndian.Uint32(body),
		Text:  CString(body[4:]),
	}, nil
}

// ScopeNames splits the comma-joined list a scopes answer carries.
// The wildcard '*' comes first when the node relays plain floods, and
// names arrive with their '#' already stripped.
func ScopeNames(text string) []string {
	var out []string
	for name := range strings.SplitSeq(text, ",") {
		if n := strings.TrimSpace(name); n != "" {
			out = append(out, n)
		}
	}
	return out
}

// CString reads a wire string up to its terminator — the form every
// name, password and list crosses the air in.
func CString(b []byte) string {
	before, _, _ := bytes.Cut(b, []byte{0})
	return string(before)
}

// pathBytes is how many bytes a path descriptor describes.
func pathBytes(pathLen uint8) int {
	return int(pathLen&63) * (int(pathLen>>6) + 1)
}

// The roles a server grants its clients — the reference's PERM_ACL_*
// in ClientACL.h, living in the low two bits of the permission byte.
// Guest is the zero role and the one no server persists: granting it
// is how an entry is removed. Admin is admin at exactly three, never
// at "non-zero". The upper bits are the server's own (telemetry
// permissions on the reference) and survive a re-login untouched.
const (
	PermRoleMask  uint8 = 0x03
	PermGuest     uint8 = 0x00
	PermReadOnly  uint8 = 0x01
	PermReadWrite uint8 = 0x02
	PermAdmin     uint8 = 0x03
)

// Role reads the role out of a permission byte.
func Role(perms uint8) uint8 { return perms & PermRoleMask }

// LoginReply is what a server sends back when a login succeeds: its
// clock, the verdict, the role and permissions granted, and the reply
// level it speaks at. The random blob exists so two logins never hash
// alike, and is not read by anyone.
type LoginReply struct {
	Clock uint32
	// Result is LoginOK on success; the reference defines no others.
	Result uint8
	// KeepAlive is the reference's legacy hint, in units of sixteen
	// seconds, and ships zero.
	KeepAlive uint8
	// IsAdmin and Guest are the two marks the legacy role byte can
	// carry — 1 for an admin, 2 for a client whose permission byte is
	// wholly zero — and exactly one of them, or neither. The repeater
	// only ever writes the first; the room server writes both, and a
	// companion shows the byte to its application as it came.
	IsAdmin       bool
	Guest         bool
	Permissions   uint8
	FirmwareLevel uint8
}

// loginReplyLen is the reference's reply, field for field.
const loginReplyLen = 13

// The legacy role byte's two marks: the repeater's is_admin, and the
// room server's "permissions == 0" — a guest — which its clients
// still read (simple_room_server onAnonDataRecv, reply_data[6]).
const (
	loginMarkAdmin uint8 = 1
	loginMarkGuest uint8 = 2
)

// FrameKeepAliveRequest builds the authenticated keep-alive body. The room
// synchronisation cursor is present for every contact; non-room peers simply
// receive zero, matching the reference companion.
func FrameKeepAliveRequest(syncSince uint32) []byte {
	out := []byte{ReqKeepAlive}
	return binary.LittleEndian.AppendUint32(out, syncSince)
}

// keepAlivePlainLen is the plaintext a keep-alive occupies once its
// cursor is present: the admin tag, the type and four cursor bytes. A
// shorter request carries no cursor, and both ends hash it as though
// the cursor were four zero bytes — the reference server zero-fills
// the slot before hashing exactly so the client's expectation matches.
const keepAlivePlainLen = 9

// ParseKeepAliveRequest reads the cursor out of a keep-alive body — the
// bytes after the admin tag. Zero, whether the client sent zero or
// nothing at all, means "leave my cursor where it is"; a room applies
// any other value as the client's word on what it already holds.
func ParseKeepAliveRequest(body []byte) (uint32, error) {
	if len(body) < 1 {
		return 0, ErrShortFrame
	}
	if body[0] != ReqKeepAlive {
		return 0, fmt.Errorf("%w: request %#02x is not a keep-alive", ErrBadPayloadType, body[0])
	}
	if len(body) < 1+4 {
		return 0, nil
	}
	return binary.LittleEndian.Uint32(body[1:]), nil
}

// KeepAliveAckCRC is the acknowledgement both ends compute for one
// keep-alive: AckCRC over the request's first nine plaintext bytes —
// tag, type and cursor, the cursor read as zeros when the request was
// too short to carry one — and the CLIENT's public key. plain is the
// whole decrypted request, from its tag; the client computes the same
// value over what it sent to recognise the answer.
//
// Reference: simple_room_server onPeerDataRecv and BaseChatMesh
// checkConnections, which both hash nine bytes and the client key.
func KeepAliveAckCRC(plain, clientPubKey []byte) (uint32, error) {
	if len(plain) < AdminTagSize+1 {
		return 0, ErrShortFrame
	}
	var head [keepAlivePlainLen]byte
	copy(head[:], plain)
	if len(plain) < keepAlivePlainLen {
		clear(head[AdminTagSize+1:])
	}
	return AckCRC(head[:], clientPubKey), nil
}

// FrameKeepAliveAck builds the payload of the ACK a room answers a
// keep-alive with: the four CRC bytes, then how many posts the client
// has not yet received — the one ACK on the mesh that carries a fifth
// byte. Wrap it with BuildAck.
func FrameKeepAliveAck(crc uint32, unsynced uint8) []byte {
	out := binary.LittleEndian.AppendUint32(make([]byte, 0, 5), crc)
	return append(out, unsynced)
}

// ParseKeepAliveAck reads one on the client side. A plain four-byte
// ACK — a repeater's answer, or an older room's — reports no count.
func ParseKeepAliveAck(payload []byte) (uint32, uint8, error) {
	if len(payload) < 4 {
		return 0, 0, ErrShortFrame
	}
	var unsynced uint8
	if len(payload) > 4 {
		unsynced = payload[4]
	}
	return binary.LittleEndian.Uint32(payload), unsynced, nil
}

// FrameTelemetryRequest builds the reference's telemetry request body and
// fills its four-byte uniqueness tail from the system CSPRNG.
func FrameTelemetryRequest(inversePermissions uint8) ([]byte, error) {
	return frameStandardRequest(ReqGetTelemetry, inversePermissions)
}

// FrameStatusRequest builds the reference's status request body, including
// the otherwise reserved bytes and uniqueness tail emitted by BaseChatMesh.
func FrameStatusRequest() ([]byte, error) {
	return frameStandardRequest(ReqGetStatus, 0)
}

func frameStandardRequest(kind, option uint8) ([]byte, error) {
	out := []byte{kind, option, 0, 0, 0, 0, 0, 0, 0}
	if _, err := rand.Read(out[5:9]); err != nil {
		return nil, err
	}
	return out, nil
}

// FrameLoginReply builds it, filling the uniqueness blob.
func FrameLoginReply(r LoginReply) ([]byte, error) {
	out := make([]byte, loginReplyLen)
	binary.LittleEndian.PutUint32(out, r.Clock)
	out[4] = r.Result
	out[5] = r.KeepAlive
	switch {
	case r.IsAdmin:
		out[6] = loginMarkAdmin
	case r.Guest:
		out[6] = loginMarkGuest
	}
	out[7] = r.Permissions
	if _, err := rand.Read(out[8:12]); err != nil {
		return nil, err
	}
	out[12] = r.FirmwareLevel
	return out, nil
}

// ParseLoginReply decodes one, for a client reading its own answer.
func ParseLoginReply(body []byte) (*LoginReply, error) {
	if len(body) < loginReplyLen {
		return nil, ErrShortFrame
	}
	return &LoginReply{
		Clock:         binary.LittleEndian.Uint32(body),
		Result:        body[4],
		KeepAlive:     body[5],
		IsAdmin:       body[6] == loginMarkAdmin,
		Guest:         body[6] == loginMarkGuest,
		Permissions:   body[7],
		FirmwareLevel: body[12],
	}, nil
}

// RepeaterStats is a repeater's own tally, the reference's struct
// field for field. Every count is cumulative since the node came up.
type RepeaterStats struct {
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
	// LastSNR is carried in quarter dB, as EncodeSNR packs it, but
	// over two bytes rather than one.
	LastSNR       float64
	DirectDups    uint16
	FloodDups     uint16
	RxAirtimeSecs uint32
	RecvErrors    uint32
}

// RepeaterStatsLen is the packed length the reference's struct occupies.
const RepeaterStatsLen = 56

// AppendTo packs the statistics in the reference's order, which is
// the order its C struct lays out in memory — every field aligned to
// its own width, no padding needed. The room's block repeats this
// prefix on purpose; see RoomStats.
//
//nolint:dupl // the room's stats repeat this prefix, deliberately
func (s RepeaterStats) AppendTo(b []byte) []byte {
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
	u32(s.RxAirtimeSecs)
	u32(s.RecvErrors)
	return b
}

// ParseRepeaterStats decodes them, for a client reading another
// node's status.
func ParseRepeaterStats(b []byte) (*RepeaterStats, error) {
	if len(b) < RepeaterStatsLen {
		return nil, ErrShortFrame
	}
	u16 := func(off int) uint16 { return binary.LittleEndian.Uint16(b[off:]) }
	u32 := func(off int) uint32 { return binary.LittleEndian.Uint32(b[off:]) }
	return &RepeaterStats{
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
		RxAirtimeSecs:  u32(48),
		RecvErrors:     u32(52),
	}, nil
}

// The orderings a neighbours query may ask for, as the reference
// numbers them.
const (
	NeighboursNewestFirst    uint8 = 0
	NeighboursOldestFirst    uint8 = 1
	NeighboursStrongestFirst uint8 = 2
	NeighboursWeakestFirst   uint8 = 3
)

// NeighboursQuery is what a client asks for: how many rows, from
// where in the list, in what order, and how much of each key it wants.
type NeighboursQuery struct {
	Count     uint8
	Offset    uint16
	OrderBy   uint8
	PrefixLen uint8
}

// FrameNeighboursQuery builds the request body — the version byte the
// reference reserves, then the parameters, then a blob so two
// identical queries do not hash alike.
func FrameNeighboursQuery(q NeighboursQuery) ([]byte, error) {
	out := make([]byte, 11)
	out[0] = ReqGetNeighbours
	out[1] = 0 // the only version defined
	out[2] = q.Count
	binary.LittleEndian.PutUint16(out[3:], q.Offset)
	out[5] = q.OrderBy
	out[6] = q.PrefixLen
	if _, err := rand.Read(out[7:11]); err != nil {
		return nil, err
	}
	return out, nil
}

// ParseNeighboursQuery decodes one. Version zero is the only one
// defined; anything else is a question this library cannot answer.
func ParseNeighboursQuery(args []byte) (*NeighboursQuery, error) {
	if len(args) < 7 {
		return nil, ErrShortFrame
	}
	if args[1] != 0 {
		return nil, fmt.Errorf("%w: neighbours %d", ErrUnknownVersion, args[1])
	}
	prefix := args[6]
	if int(prefix) > PubKeySize {
		prefix = PubKeySize
	}
	return &NeighboursQuery{
		Count:     args[2],
		Offset:    binary.LittleEndian.Uint16(args[3:]),
		OrderBy:   args[5],
		PrefixLen: prefix,
	}, nil
}

// NeighbourEntry is one row of the answer: as much of the node's key
// as was asked for, how long ago it was heard, and at what signal.
type NeighbourEntry struct {
	PubKeyPrefix []byte
	HeardSecsAgo uint32
	SNR          float64
}

// NeighboursReply is the answer: how many the node knows, and the
// rows that fit.
type NeighboursReply struct {
	Total   int
	Entries []NeighbourEntry
}

// NeighboursMaxBody bounds the rows a reply may carry, the reference's
// own results buffer.
const NeighboursMaxBody = 130

// FrameNeighbours packs as many entries as fit, and reports the count
// it actually wrote rather than the count it was given — a reply that
// claimed more rows than it carried would strand its reader.
func FrameNeighbours(total int, entries []NeighbourEntry) []byte {
	var rows []byte
	written := 0
	for _, e := range entries {
		if len(rows)+len(e.PubKeyPrefix)+5 > NeighboursMaxBody {
			break
		}
		rows = append(rows, e.PubKeyPrefix...)
		rows = binary.LittleEndian.AppendUint32(rows, e.HeardSecsAgo)
		rows = append(rows, EncodeSNR(e.SNR))
		written++
	}
	out := binary.LittleEndian.AppendUint16(nil, uint16(total))
	out = binary.LittleEndian.AppendUint16(out, uint16(written))
	return append(out, rows...)
}

// ParseNeighbours decodes the answer. The key width is not on the
// wire — the asker chose it — so the caller supplies what it asked
// for.
func ParseNeighbours(body []byte, prefixLen int) (*NeighboursReply, error) {
	if len(body) < 4 {
		return nil, ErrShortFrame
	}
	if prefixLen <= 0 || prefixLen > PubKeySize {
		return nil, fmt.Errorf("%w: a neighbours reply is read with the width that was asked for", ErrBadKeyPrefix)
	}
	r := &NeighboursReply{Total: int(binary.LittleEndian.Uint16(body))}
	returned := int(binary.LittleEndian.Uint16(body[2:]))
	rows := body[4:]
	entry := prefixLen + 5
	for range returned {
		if len(rows) < entry {
			return nil, ErrShortFrame
		}
		r.Entries = append(r.Entries, NeighbourEntry{
			PubKeyPrefix: bytes.Clone(rows[:prefixLen]),
			HeardSecsAgo: binary.LittleEndian.Uint32(rows[prefixLen:]),
			SNR:          DecodeSNR(rows[prefixLen+4]),
		})
		rows = rows[entry:]
	}
	return r, nil
}
