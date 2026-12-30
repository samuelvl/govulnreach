package runner

import (
	"example.com/cases/reachable/plugin-dispatch/component"
	"example.com/cases/reachable/plugin-dispatch/host"
)

func Run(factories []component.Factory) { host.Run(factories) }
