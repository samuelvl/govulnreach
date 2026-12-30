package host

import "example.com/cases/reachable/plugin-dispatch/component"

func Run(factories []component.Factory) {
	for _, factory := range factories {
		factory.Create().Start()
	}
}
