package receiver

import (
	"example.com/cases/reachable/field-function-hub/component"
	"example.com/vulnerable/parser"
)

type receiver struct{}

func (receiver) Start() { run(func() { _, _ = jsonutils.WriteJSON(nil) }) }

func run(start func()) { start() }

func NewFactory() component.Factory {
	return component.NewFactory(func() component.Component { return receiver{} })
}
