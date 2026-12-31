package conn

import "context"

type Conn struct {
	cancel context.CancelFunc
	err    error
}

func New(ctx context.Context) *Conn {
	_, cancel := context.WithCancel(ctx)
	return &Conn{cancel: cancel}
}

func (c *Conn) Write(data []byte) (int, error) {
	if c.err != nil {
		c.cancel()
	}
	return len(data), nil
}
