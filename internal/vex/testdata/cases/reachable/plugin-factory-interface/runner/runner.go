package runner

import (
	"example.com/cases/reachable/plugin-factory-interface/component"
	"example.com/cases/reachable/plugin-factory-interface/host"
)

func Run(factories []component.Factory) { host.Run(factories) }
