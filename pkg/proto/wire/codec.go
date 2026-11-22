package wire

import (
	"bytes"
	"context"
	"fmt"
	"io"

	"connectrpc.com/connect/v2"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/proto"
)

// Codec returns the only codec that servers and clients here register: protojson, which refuses unknown fields, a field
// given twice and bytes after the message. connect-go's own JSON codec turns the refusal of unknown fields off.
func Codec() connect.Codec { return jsonCodec{} }

type jsonCodec struct{}

func (jsonCodec) Name() string { return connect.CodecNameJSON }

func (jsonCodec) MarshalWrite(_ context.Context, dst io.Writer, msg any) error {
	m, ok := msg.(proto.Message)
	if !ok {
		return fmt.Errorf("wire: %T is not a protobuf message", msg)
	}
	b, err := protojson.MarshalOptions{}.Marshal(m)
	if err != nil {
		return fmt.Errorf("wire: marshal %T: %w", msg, err)
	}
	if _, err := dst.Write(b); err != nil {
		return fmt.Errorf("wire: write %T: %w", msg, err)
	}
	return nil
}

func (jsonCodec) UnmarshalRead(_ context.Context, src io.Reader, msg any) error {
	m, ok := msg.(proto.Message)
	if !ok {
		return fmt.Errorf("wire: %T is not a protobuf message", msg)
	}
	// connect-go hands over the buffer that it already read and bounded, so the message is not held a second time.
	// protojson copies what it keeps, so the buffer can go back to connect-go's pool afterwards.
	var b []byte
	if buf, ok := src.(*bytes.Buffer); ok {
		b = buf.Bytes()
	} else {
		var err error
		if b, err = io.ReadAll(src); err != nil {
			return fmt.Errorf("wire: read %T: %w", msg, err)
		}
	}
	if err := (protojson.UnmarshalOptions{DiscardUnknown: false}).Unmarshal(b, m); err != nil {
		return fmt.Errorf("wire: unmarshal %T: %w", msg, err)
	}
	return nil
}
