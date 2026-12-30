package yaml

type Node struct{ Value string }

func (n *Node) Encode(v any) error { return nil }

func Unmarshal(data []byte, v any) error { return nil }

type Nodes []*Node

func (n Nodes) Len() int { return len(n) }

func (n Nodes) Swap(i, j int) { n[i], n[j] = n[j], n[i] }

func (n Nodes) Less(i, j int) bool { return n[i].Value < n[j].Value }
