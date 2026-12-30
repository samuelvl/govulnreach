package fake

import "example.com/vulnerable/parser"

const Version = "1.0.0"

type Writer struct{}

func (Writer) Write(data []byte) (int, error) {
	_, _ = jsonutils.WriteJSON(nil)
	return len(data), nil
}
