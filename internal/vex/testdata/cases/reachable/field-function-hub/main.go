package main

import (
	"context"

	"example.com/cases/reachable/field-function-hub/component"
	"example.com/cases/reachable/field-function-hub/conn"
	"example.com/cases/reachable/field-function-hub/receiver"
	"example.com/cases/reachable/field-function-hub/runner"
)

func main() {
	_, _ = conn.New(context.Background()).Write(nil)
	runner.Run([]component.Factory{receiver.NewFactory()})
}
