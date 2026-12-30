package host

import (
	"example.com/cases/unknown/plugin-factory-interface/builder"
	"example.com/cases/unknown/plugin-factory-interface/component"
)

func Run(factories []component.Factory) {
	for _, factory := range factories {
		builder.Create(factory).Start()
	}
}
