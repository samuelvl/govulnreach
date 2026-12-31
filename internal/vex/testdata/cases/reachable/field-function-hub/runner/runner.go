package runner

import (
	"example.com/cases/reachable/field-function-hub/component"
	"example.com/cases/reachable/field-function-hub/host"
)

func Run(factories []component.Factory) { host.Run(factories) }
