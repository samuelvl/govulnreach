package host

import (
	"example.com/cases/reachable/plugin-factory-interface/builder"
	"example.com/cases/reachable/plugin-factory-interface/component"
)

func Run(factories []component.Factory) {
	for _, factory := range factories {
		builder.Create(factory).Start()
	}
}
