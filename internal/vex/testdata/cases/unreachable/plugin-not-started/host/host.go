package host

import "example.com/cases/unreachable/plugin-not-started/component"

func Run(factories []component.Factory) {
	for _, factory := range factories {
		_ = factory.Create()
	}
}
