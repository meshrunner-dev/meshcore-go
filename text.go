package meshcore

import (
	"crypto/rand"
	"encoding/binary"
	"fmt"
	"strings"
	"time"
)

// The decrypted plaintext of a text message, peer or group, begins with
// a 4-byte little-endian timestamp and a flags byte, then the text. The
// flags byte carries the message subtype in its upper six bits and, for
// peer messages, a retransmission counter in its low two.

// Text message subtypes (the flags byte's upper six bits).
const (
	TxtTypePlain       uint8 = 0 // a plain text message
	TxtTypeCLIData     uint8 = 1 // CLI output
	TxtTypeSignedPlain uint8 = 2 // plain text, signed by the sender
	TxtTypeCLICommand  uint8 = 3 // an explicit CLI command
)

// SignedPrefixSize is the author prefix a signed-plain text carries
// ahead of its words: the first bytes of the author's public key.
const SignedPrefixSize = 4

// TextPlaintext is the decrypted content of a TXT_MSG (the plaintext
// behind a peer Datagram).
type TextPlaintext struct {
	Timestamp time.Time
	Type      uint8 // one of TxtType*
	Attempt   uint8 // retransmission counter
	// SignedPrefix is the sender's four-byte synchronisation prefix on
	// signed-plain messages. It is empty for every other subtype.
	SignedPrefix []byte
	Text         string
}

// BuildTextPlaintext builds the plaintext of a plain or CLI text
// message: timestamp, a flags byte carrying the subtype, then the text.
// Seal it with BuildDatagram(PayloadTypeTxtMsg, …).
func BuildTextPlaintext(sentAt time.Time, txtType uint8, text string) []byte {
	return BuildTextPlaintextAttempt(sentAt, txtType, text, 0)
}

// BuildTextPlaintextAttempt is BuildTextPlaintext with a retransmission
// counter. Attempts 0-3 ride in the low two bits of the flags byte;
// beyond that the byte wraps, so a [0x00][attempt] tail is appended to
// keep each retransmission's packet hash distinct — matching the
// reference composeMsgPacket. The expected ACK (see AckCRC) is computed
// over the timestamp‖flags‖text, NOT the tail, so recompute it per
// attempt.
func BuildTextPlaintextAttempt(sentAt time.Time, txtType uint8, text string, attempt int) []byte {
	out := make([]byte, 5, 5+len(text)+2)
	binary.LittleEndian.PutUint32(out, uint32(sentAt.Unix()))
	out[4] = byte(attempt&0x03) | txtType<<2
	out = append(out, text...)
	if attempt > 3 {
		out = append(out, 0x00, byte(attempt))
	}
	return out
}

// BuildSignedTextPlaintext builds the plaintext of a signed-plain text
// — the subtype a room server pushes posts in: the post's timestamp,
// the flags byte carrying the subtype and two attempt bits, the
// author's four-byte key prefix, then the text with no terminator (the
// cipher's padding ends it). The attempt bits are the reference's
// random two: a retry must hash differently from the push it repeats,
// and so must the ACK it expects, so the caller draws them fresh per
// attempt. Seal it with BuildDatagram(PayloadTypeTxtMsg, …);
// ParseTextPlaintext reads it back with the prefix in SignedPrefix.
//
// Reference: simple_room_server pushPostToClient.
func BuildSignedTextPlaintext(sentAt time.Time, authorPrefix []byte, text string, attempt uint8) ([]byte, error) {
	if len(authorPrefix) != SignedPrefixSize {
		return nil, fmt.Errorf("%w: a signed text carries %d author bytes", ErrBadKeyPrefix, SignedPrefixSize)
	}
	out := make([]byte, 5, 5+SignedPrefixSize+len(text))
	binary.LittleEndian.PutUint32(out, uint32(sentAt.Unix()))
	out[4] = TxtTypeSignedPlain<<2 | attempt&0x03
	out = append(out, authorPrefix...)
	return append(out, text...), nil
}

// ParseTextPlaintext decodes a TXT_MSG plaintext. The body may be zero-
// padded by the cipher block, so the text ends at its first NUL; a
// non-zero byte past that NUL is the extended retransmission counter.
func ParseTextPlaintext(plain []byte) (*TextPlaintext, error) {
	if len(plain) < 5 {
		return nil, ErrShortFrame
	}
	flags := plain[4]
	m := &TextPlaintext{
		Timestamp: time.Unix(int64(binary.LittleEndian.Uint32(plain[:4])), 0),
		Type:      flags >> 2,
		Attempt:   flags & 0x03,
	}
	body := plain[5:]
	// A signed message carries a 4-byte prefix (the sender's sync time)
	// ahead of the text.
	if m.Type == TxtTypeSignedPlain {
		if len(body) < SignedPrefixSize {
			return nil, ErrShortFrame
		}
		m.SignedPrefix = append([]byte(nil), body[:SignedPrefixSize]...)
		body = body[SignedPrefixSize:]
	}
	text, tail := splitCString(body)
	m.Text = text
	if len(tail) >= 1 && tail[0] != 0 {
		m.Attempt = tail[0]
	}
	return m, nil
}

// TextAckPreimage returns the bytes an ACK hashes for one decrypted
// text: the content up to the end of the text, and no further. The
// cipher pads what it seals, and the sender hashed what it wrote, not
// what the padding made of it — so an ACK computed over the whole
// plaintext correlates with nothing.
//
// Reference: BaseChatMesh onMessageRecv, which hashes 5 + strlen(text)
// bytes, and the signed variant that skips its four-byte prefix first.
func TextAckPreimage(plain []byte) ([]byte, error) {
	message, err := ParseTextPlaintext(plain)
	if err != nil {
		return nil, err
	}
	return textAckPreimage(plain, message)
}

// textAckPreimage is TextAckPreimage for a caller that has already
// parsed, so one reception is not decoded twice on its way to an ack.
func textAckPreimage(plain []byte, message *TextPlaintext) ([]byte, error) {
	bodyOffset := 5
	if message.Type == TxtTypeSignedPlain {
		if len(message.SignedPrefix) != SignedPrefixSize {
			return nil, ErrShortFrame
		}
		bodyOffset += len(message.SignedPrefix)
	}
	if bodyOffset+len(message.Text) > len(plain) {
		return nil, ErrShortFrame
	}
	return plain[:bodyOffset+len(message.Text)], nil
}

// BuildTextAckBody creates the ACK payload returned for one decrypted
// text plaintext. Plain text carries its CRC, extended-attempt byte
// and one random uniqueness byte; signed text carries only its CRC;
// both CLI subtypes are owed no body at all. ackPubKey is the public
// key the reference hashes for this subtype: the sender's key for
// plain text and the receiver's key for signed text.
//
// A subtype owed nothing answers a nil body and a nil error. Its
// packet-returning sibling, BuildCommandAck, answers ErrNoAck for the
// same question: a nil slice is a value a caller can carry, a nil
// packet is not.
//
// Reference: BaseChatMesh onMessageRecv and onSignedMessageRecv.
func BuildTextAckBody(plain, ackPubKey []byte) ([]byte, error) {
	message, err := ParseTextPlaintext(plain)
	if err != nil {
		return nil, err
	}
	preimage, err := textAckPreimage(plain, message)
	if err != nil {
		return nil, err
	}
	switch message.Type {
	case TxtTypePlain:
		ack := make([]byte, 6)
		binary.LittleEndian.PutUint32(ack, AckCRC(preimage, ackPubKey))
		// The attempt byte sits one past the text the preimage ends
		// on — the null terminator the reference writes lies between.
		if tailAt := len(preimage) + 1; tailAt < len(plain) {
			ack[4] = plain[tailAt]
		}
		if _, err := rand.Read(ack[5:]); err != nil {
			return nil, err
		}
		return ack, nil
	case TxtTypeSignedPlain:
		ack := make([]byte, 4)
		binary.LittleEndian.PutUint32(ack, AckCRC(preimage, ackPubKey))
		return ack, nil
	case TxtTypeCLIData, TxtTypeCLICommand:
		// Owed no body, which is an answer and not a fault: both
		// carry their own correlation and are answered by the reply.
		return nil, nil
	default:
		return nil, fmt.Errorf("%w: text subtype %d has no ACK", ErrBadPayloadType, message.Type)
	}
}

// GroupTextPlaintext is the decrypted content of a GRP_TXT — a channel
// message whose text is prefixed with the sender's name.
type GroupTextPlaintext struct {
	Timestamp time.Time
	Sender    string
	Text      string
}

// GroupDataPlaintext is the decrypted content of GRP_DATA.
type GroupDataPlaintext struct {
	Type uint16
	Data []byte
}

// BuildGroupData builds the inner GRP_DATA plaintext: data type, byte length,
// then the opaque application bytes. Seal it with BuildGroupDatagram.
func BuildGroupData(dataType uint16, data []byte) ([]byte, error) {
	if len(data) > 255 {
		return nil, ErrPayloadFull
	}
	out := make([]byte, 0, 3+len(data))
	out = binary.LittleEndian.AppendUint16(out, dataType)
	out = append(out, byte(len(data)))
	return append(out, data...), nil
}

// ParseGroupData decodes an inner GRP_DATA plaintext and refuses a declared
// length that the decrypted bytes do not contain.
func ParseGroupData(plain []byte) (*GroupDataPlaintext, error) {
	if len(plain) < 3 {
		return nil, ErrShortFrame
	}
	length := int(plain[2])
	if len(plain) < 3+length {
		return nil, ErrShortFrame
	}
	return &GroupDataPlaintext{
		Type: binary.LittleEndian.Uint16(plain),
		Data: append([]byte(nil), plain[3:3+length]...),
	}, nil
}

// ValidNodeName reports whether a name is one the reference accepts at
// a console: it refuses [ ] \ : , ? *. No wire format asks for that —
// an advert carries any bytes, and CMD_SET_ADVERT_NAME stores a name
// unread — but a name is joined into text its reader takes apart
// again, and two of the seven cut there. BuildGroupText writes
// "<sender>: <text>" for ParseGroupText to split on the first ": ",
// and an application writes a mention as "@[<name>]" and matches its
// own by containment, so a bracketed name carries a second mention
// whole. Validate a name before it reaches either.
//
// Reference: MeshCore AdvertDataParser::isValidName, called from
// companion_radio MyMesh::handleCommand.
func ValidNodeName(name string) bool {
	return !strings.ContainsAny(name, `[]\:,?*`)
}

// BuildGroupText builds a GRP_TXT plaintext: timestamp, a zero flags
// byte (plain is the only group subtype the reference accepts), then
// "sender: text". Seal it with BuildGroupDatagram(PayloadTypeGrpTxt, …).
func BuildGroupText(sentAt time.Time, sender, text string) []byte {
	out := make([]byte, 5, 5+len(sender)+2+len(text))
	binary.LittleEndian.PutUint32(out, uint32(sentAt.Unix()))
	out[4] = 0 // TXT_TYPE_PLAIN — the reference drops any other group type
	out = append(out, sender...)
	out = append(out, ':', ' ')
	return append(out, text...)
}

// ParseGroupText decodes a GRP_TXT plaintext, splitting the "sender: text"
// body. A missing separator leaves Sender empty and the whole body as
// Text.
func ParseGroupText(plain []byte) (*GroupTextPlaintext, error) {
	if len(plain) < 5 {
		return nil, ErrShortFrame
	}
	if plain[4]>>2 != 0 {
		return nil, fmt.Errorf("%w: group text subtype %d", ErrBadPayloadType, plain[4]>>2)
	}
	m := &GroupTextPlaintext{
		Timestamp: time.Unix(int64(binary.LittleEndian.Uint32(plain[:4])), 0),
	}
	body, _ := splitCString(plain[5:])
	if sender, text, found := strings.Cut(body, ": "); found {
		m.Sender, m.Text = sender, text
	} else {
		m.Text = body
	}
	return m, nil
}

// splitCString returns the bytes before the first NUL as a string, and
// whatever follows that NUL. With no NUL, the whole slice is the string
// and the remainder is empty.
func splitCString(b []byte) (string, []byte) {
	for i, c := range b {
		if c == 0 {
			return string(b[:i]), b[i+1:]
		}
	}
	return string(b), nil
}
