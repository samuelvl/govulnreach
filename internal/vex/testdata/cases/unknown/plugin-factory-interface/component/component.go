package component

type Component interface{ Start() }

type Factory interface{ Create() Component }

type factory struct{ create func() Component }

func NewFactory(create func() Component) Factory { return factory{create: create} }

func (f factory) Create() Component { return f.create() }
