package encoder

import (
	"encoding/json"
	"io"
)

type ReflectedEncoder interface{ Encode(any) error }

func New(w io.Writer) ReflectedEncoder { return json.NewEncoder(w) }

func Write(enc ReflectedEncoder, v any) error { return enc.Encode(v) }
