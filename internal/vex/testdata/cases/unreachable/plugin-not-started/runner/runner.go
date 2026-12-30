package runner

import (
	"example.com/cases/unreachable/plugin-not-started/component"
	"example.com/cases/unreachable/plugin-not-started/host"
)

func Run(factories []component.Factory) { host.Run(factories) }
