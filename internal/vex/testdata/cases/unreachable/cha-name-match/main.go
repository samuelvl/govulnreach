package main

import (
	"os"

	"example.com/cases/unreachable/cha-name-match/encoder"
	"example.com/vulnerable/yaml"
)

type TimeEncoder struct{}

func (TimeEncoder) UnmarshalYAML() error {
	return encoder.Write(encoder.New(os.Stdout), "time")
}

var _ interface{ UnmarshalYAML() error } = TimeEncoder{}

func main() {
	var node yaml.Node
	_ = yaml.Unmarshal(nil, &node)
	_ = encoder.Write(encoder.New(os.Stdout), node.Value)
}
