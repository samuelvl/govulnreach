package main

import (
	"example.com/cases/unknown/plugin-factory-interface/component"
	"example.com/cases/unknown/plugin-factory-interface/receiver"
	"example.com/cases/unknown/plugin-factory-interface/runner"
)

func main() { runner.Run([]component.Factory{receiver.NewFactory()}) }
