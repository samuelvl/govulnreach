package main

import (
	"fmt"
	"os"

	"example.com/cases/reachable/hub-shortcut/component"
	"example.com/cases/reachable/hub-shortcut/fake"
	"example.com/cases/reachable/hub-shortcut/receiver"
	"example.com/cases/reachable/hub-shortcut/runner"
)

func main() {
	_, _ = fmt.Fprint(os.Stdout, fake.Version)
	runner.Run([]component.Factory{receiver.NewFactory()})
}
