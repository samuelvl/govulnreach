package yaml

type Node struct{ Value string }

func (n *Node) Encode(v any) error { return nil }

func Unmarshal(data []byte, v any) error { return nil }
