package main

import (
	"example.com/cases/reachable/plugin-factory-interface/component"
	"example.com/cases/reachable/plugin-factory-interface/receiver"
	"example.com/cases/reachable/plugin-factory-interface/runner"
)

func main() { runner.Run([]component.Factory{receiver.NewFactory()}) }
