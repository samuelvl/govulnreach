package main

import (
	"example.com/cases/reachable/plugin-dispatch/component"
	"example.com/cases/reachable/plugin-dispatch/receiver"
	"example.com/cases/reachable/plugin-dispatch/runner"
)

func main() { runner.Run([]component.Factory{receiver.NewFactory()}) }
