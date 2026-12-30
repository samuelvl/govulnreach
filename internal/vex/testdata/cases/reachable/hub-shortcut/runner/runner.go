package runner

import (
	"example.com/cases/reachable/hub-shortcut/component"
	"example.com/cases/reachable/hub-shortcut/host"
)

func Run(factories []component.Factory) { host.Run(factories) }
