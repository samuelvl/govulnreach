package component

type Component interface{ Start() }

type Factory struct{ create func() Component }

func NewFactory(create func() Component) Factory { return Factory{create: create} }

func (f Factory) Create() Component { return f.create() }
