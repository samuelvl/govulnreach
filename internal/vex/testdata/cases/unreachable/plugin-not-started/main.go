package main

import (
	"example.com/cases/unreachable/plugin-not-started/component"
	"example.com/cases/unreachable/plugin-not-started/receiver"
	"example.com/cases/unreachable/plugin-not-started/runner"
)

func main() { runner.Run([]component.Factory{receiver.NewFactory()}) }
