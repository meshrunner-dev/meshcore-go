package companion

import (
	"bytes"
	"errors"
	"io"
	"testing"

	meshcore "meshrunner.dev/pkg/meshcore"
)

func TestTCPEnvelopeGolden(t *testing.T) {
	// The reference's framing is direction, uint16 little-endian length,
	// payload. This is CMD_DEVICE_QUERY targeting companion protocol v3.
	want := []byte{'<', 2, 0, byte(CommandDeviceQuery), 3}
	var wire bytes.Buffer
	if err := WriteFrame(&wire, ToDevice, []byte{byte(CommandDeviceQuery), 3}); err != nil {
		t.Fatalf("WriteFrame: %v", err)
	}
	if !bytes.Equal(wire.Bytes(), want) {
		t.Fatalf("wire = % X, want % X", wire.Bytes(), want)
	}
	got, err := ReadFrame(&wire, ToDevice)
	if err != nil {
		t.Fatalf("ReadFrame: %v", err)
	}
	if got.Direction != ToDevice || !bytes.Equal(got.Payload, want[3:]) {
		t.Fatalf("frame = %+v, want direction %q payload % X", got, ToDevice, want[3:])
	}
}

func TestReadFrameHandlesFragmentedInput(t *testing.T) {
	wire := []byte{'>', 3, 0, byte(ResponseError), byte(ErrBadState), 0x7f}
	got, err := ReadFrame(&oneByteReader{r: bytes.NewReader(wire)}, ToApplication)
	if err != nil {
		t.Fatalf("ReadFrame: %v", err)
	}
	if !bytes.Equal(got.Payload, wire[3:]) {
		t.Fatalf("payload = % X, want % X", got.Payload, wire[3:])
	}
}

func TestWriteFrameHandlesShortWrites(t *testing.T) {
	w := &shortWriter{limit: 1}
	if err := WriteFrame(w, ToApplication, []byte{byte(ResponseOK)}); err != nil {
		t.Fatalf("WriteFrame: %v", err)
	}
	want := []byte{'>', 1, 0, byte(ResponseOK)}
	if !bytes.Equal(w.buf.Bytes(), want) {
		t.Fatalf("wire = % X, want % X", w.buf.Bytes(), want)
	}
}

func TestReadFrameRejectsAndConsumesWrongDirection(t *testing.T) {
	wire := bytes.NewBuffer([]byte{
		'>', 1, 0, byte(ResponseOK),
		'<', 1, 0, byte(CommandSyncNextMessage),
	})
	if _, err := ReadFrame(wire, ToDevice); !errors.Is(err, ErrDirection) {
		t.Fatalf("wrong direction error = %v", err)
	}
	got, err := ReadFrame(wire, ToDevice)
	if err != nil {
		t.Fatalf("second frame: %v", err)
	}
	if !bytes.Equal(got.Payload, []byte{byte(CommandSyncNextMessage)}) {
		t.Fatalf("second payload = % X", got.Payload)
	}
}

func TestReadFrameRejectsAndConsumesOversize(t *testing.T) {
	n := MaxPayload + 1
	wire := bytes.NewBuffer([]byte{'<', byte(n), byte(n >> 8)})
	wire.Write(bytes.Repeat([]byte{0xaa}, n))
	wire.Write([]byte{'<', 1, 0, byte(CommandAppStart)})
	if _, err := ReadFrame(wire, ToDevice); !errors.Is(err, ErrPayloadTooLarge) {
		t.Fatalf("oversize error = %v", err)
	}
	if _, err := ReadFrame(wire, ToDevice); err != nil {
		t.Fatalf("stream not aligned after oversize: %v", err)
	}
}

func TestRawLogPushCarriesAWholePacket(t *testing.T) {
	payload := append([]byte{byte(PushLogRXData), 8, 0xa0}, bytes.Repeat([]byte{0x55}, meshcore.MaxTransUnit)...)
	if _, err := MarshalResponse(Push{Code: PushLogRXData, Body: payload[1:]}); err != nil {
		t.Fatalf("MarshalResponse: %v", err)
	}
	var wire bytes.Buffer
	if err := WriteFrame(&wire, ToApplication, payload); err != nil {
		t.Fatalf("WriteFrame: %v", err)
	}
	got, err := ReadFrame(&wire, ToApplication)
	if err != nil || !bytes.Equal(got.Payload, payload) {
		t.Fatalf("ReadFrame = % X, %v", got.Payload, err)
	}
}

func TestOnlyTheRawLogPushExceedsMaxPayload(t *testing.T) {
	advert := append([]byte{byte(PushAdvert)}, bytes.Repeat([]byte{0x55}, MaxPayload)...)
	if _, err := MarshalResponse(Push{Code: PushAdvert, Body: advert[1:]}); !errors.Is(err, ErrInvalidResponse) {
		t.Fatalf("MarshalResponse long advert error = %v", err)
	}
	if err := WriteFrame(io.Discard, ToApplication, advert); !errors.Is(err, ErrPayloadTooLarge) {
		t.Fatalf("WriteFrame long advert error = %v", err)
	}
	rawLog := append([]byte{byte(PushLogRXData)}, bytes.Repeat([]byte{0x55}, MaxPayload)...)
	if err := WriteFrame(io.Discard, ToDevice, rawLog); !errors.Is(err, ErrPayloadTooLarge) {
		t.Fatalf("WriteFrame long frame to the device error = %v", err)
	}
	wire := bytes.NewBuffer([]byte{'>', byte(len(advert)), byte(len(advert) >> 8)})
	wire.Write(advert)
	wire.Write([]byte{'>', 1, 0, byte(PushAdvert)})
	if _, err := ReadFrame(wire, ToApplication); !errors.Is(err, ErrPayloadTooLarge) {
		t.Fatalf("ReadFrame long advert error = %v", err)
	}
	if _, err := ReadFrame(wire, ToApplication); err != nil {
		t.Fatalf("stream not aligned after a long advert: %v", err)
	}
}

func TestFrameRejectsEmptyPayload(t *testing.T) {
	if err := WriteFrame(io.Discard, ToDevice, nil); !errors.Is(err, ErrEmptyPayload) {
		t.Fatalf("WriteFrame empty error = %v", err)
	}
	if _, err := ReadFrame(bytes.NewReader([]byte{'<', 0, 0}), ToDevice); !errors.Is(err, ErrEmptyPayload) {
		t.Fatalf("ReadFrame empty error = %v", err)
	}
}

type oneByteReader struct {
	r *bytes.Reader
}

func (r *oneByteReader) Read(p []byte) (int, error) {
	if len(p) > 1 {
		p = p[:1]
	}
	return r.r.Read(p)
}

type shortWriter struct {
	buf   bytes.Buffer
	limit int
}

func (w *shortWriter) Write(p []byte) (int, error) {
	if len(p) > w.limit {
		p = p[:w.limit]
	}
	return w.buf.Write(p)
}
