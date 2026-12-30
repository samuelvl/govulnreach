package runner

import (
	"example.com/cases/unknown/plugin-factory-interface/component"
	"example.com/cases/unknown/plugin-factory-interface/host"
)

func Run(factories []component.Factory) { host.Run(factories) }
