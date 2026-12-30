package builder

import "example.com/cases/unknown/plugin-factory-interface/component"

func Create(factory component.Factory) component.Component { return factory.Create() }
