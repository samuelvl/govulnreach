package receiver

import (
	"example.com/cases/unreachable/plugin-not-started/component"
	"example.com/vulnerable/parser"
)

type receiver struct{}

func (receiver) Start() { _, _ = jsonutils.WriteJSON(nil) }

func NewFactory() component.Factory {
	return component.NewFactory(func() component.Component { return receiver{} })
}
