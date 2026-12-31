package host

import "example.com/cases/reachable/field-function-hub/component"

func Run(factories []component.Factory) {
	for _, factory := range factories {
		factory.Create().Start()
	}
}
