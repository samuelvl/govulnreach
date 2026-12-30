package main

import (
	"example.com/cases/unknown/target-value-escapes/lib"
	"example.com/vulnerable/yaml"
)

func main() { lib.Sort(yaml.Nodes{{Value: "b"}, {Value: "a"}}) }
