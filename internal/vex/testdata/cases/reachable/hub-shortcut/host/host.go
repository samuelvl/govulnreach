package host

import "example.com/cases/reachable/hub-shortcut/component"

func Run(factories []component.Factory) {
	for _, factory := range factories {
		factory.Create().Start()
	}
}
