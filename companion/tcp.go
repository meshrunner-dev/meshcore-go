package companion

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
)

// Direction is the first byte in the TCP/serial frame envelope.
type Direction byte

const (
	// ToDevice marks a command sent by an application to a companion.
	ToDevice Direction = '<'
	// ToApplication marks a response or push sent by a companion.
	ToApplication Direction = '>'
)

var (
	// ErrEmptyPayload reports an envelope the reference cannot consume: its
	// receiver treats a zero length as an incomplete header forever.
	ErrEmptyPayload = errors.New("companion frame has an empty payload")
	// ErrPayloadTooLarge reports a payload beyond the reference interface's
	// fixed frame buffer.
	ErrPayloadTooLarge = errors.New("companion frame payload is too large")
	// ErrDirection reports a syntactically complete frame travelling in the
	// wrong direction for the endpoint reading it.
	ErrDirection = errors.New("unexpected companion frame direction")
)

// Frame is one TCP/serial envelope. Payload begins with a command, response or
// push code; its contents are deliberately left to the typed protocol codecs.
type Frame struct {
	Direction Direction
	Payload   []byte
}

// ReadFrame reads exactly one envelope. The complete declared payload is
// consumed before a direction error is returned, leaving a stream aligned for
// the next frame.
func ReadFrame(r io.Reader, want Direction) (Frame, error) {
	var header [3]byte
	if _, err := io.ReadFull(r, header[:]); err != nil {
		return Frame{}, fmt.Errorf("read companion frame header: %w", err)
	}
	n := int(binary.LittleEndian.Uint16(header[1:]))
	if n == 0 {
		return Frame{}, ErrEmptyPayload
	}
	ceiling := MaxPayload
	if want == ToApplication {
		ceiling = MaxRawLogPayload
	}
	if n > ceiling {
		if _, err := io.CopyN(io.Discard, r, int64(n)); err != nil {
			return Frame{}, fmt.Errorf("discard oversized companion frame: %w", err)
		}
		return Frame{}, fmt.Errorf("%w: %d > %d", ErrPayloadTooLarge, n, ceiling)
	}
	payload := make([]byte, n)
	if _, err := io.ReadFull(r, payload); err != nil {
		return Frame{}, fmt.Errorf("read companion frame payload: %w", err)
	}
	direction := Direction(header[0])
	if direction != want {
		return Frame{}, fmt.Errorf("%w: got %q, want %q", ErrDirection, direction, want)
	}
	if limit := payloadLimit(direction, payload[0]); n > limit {
		return Frame{}, fmt.Errorf("%w: %d > %d", ErrPayloadTooLarge, n, limit)
	}
	return Frame{Direction: direction, Payload: payload}, nil
}

// WriteFrame writes exactly one envelope, retrying short writes until the
// complete header and payload have reached the stream.
func WriteFrame(w io.Writer, direction Direction, payload []byte) error {
	switch len(payload) {
	case 0:
		return ErrEmptyPayload
	default:
		if limit := payloadLimit(direction, payload[0]); len(payload) > limit {
			return fmt.Errorf("%w: %d > %d", ErrPayloadTooLarge, len(payload), limit)
		}
	}
	if direction != ToDevice && direction != ToApplication {
		return fmt.Errorf("%w: %q", ErrDirection, direction)
	}
	frame := make([]byte, 3+len(payload))
	frame[0] = byte(direction)
	binary.LittleEndian.PutUint16(frame[1:3], uint16(len(payload)))
	copy(frame[3:], payload)
	for len(frame) > 0 {
		n, err := w.Write(frame)
		if err != nil {
			return fmt.Errorf("write companion frame: %w", err)
		}
		if n == 0 {
			return fmt.Errorf("write companion frame: %w", io.ErrShortWrite)
		}
		frame = frame[n:]
	}
	return nil
}
