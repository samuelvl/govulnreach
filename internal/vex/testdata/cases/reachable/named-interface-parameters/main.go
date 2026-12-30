package main

import (
	"fmt"

	"example.com/cases/reachable/named-interface-parameters/writer"
)

func main() { _, _ = fmt.Fprint(writer.Writer{}, "value") }
