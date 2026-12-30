package writer

import "example.com/vulnerable/parser"

type Writer struct{}

func (Writer) Write(data []byte) (int, error) {
	_, _ = jsonutils.WriteJSON(nil)
	return len(data), nil
}
