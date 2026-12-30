# AGENTS.md

## Upgrade Go

Follow these steps to update the Go version of this repository.

1. Find the latest patch release of the new minor version:

   ```bash
   curl -s 'https://go.dev/dl/?mode=json' | jq -r '.[].version'
   ```

2. Set the `go` directive in `go.mod` to that release. If the local toolchain is older, the `GOTOOLCHAIN` value downloads the new one:

   ```bash
   GOTOOLCHAIN=go1.X.Y go mod edit -go=1.X.Y
   GOTOOLCHAIN=go1.X.Y go mod edit -go=1.X.Y tools/go.mod
   ```

3. Update `golang.org/x/tools` and `golang.org/x/mod` to their latest versions. The `go/packages` and `go/ssa` packages must support the language version of the analyzed source:

   ```bash
   go get golang.org/x/tools@latest golang.org/x/mod@latest
   go mod tidy
   ```

4. Update the performance budgets. The allocation counts change with the Go version. Follow [Update the budgets](internal/analyze/README.md#update-the-budgets).

## Testing

Before you commit or open a pull request, run the full regression check:

```bash
go vet ./...
go test -count=1 ./...
```

While you develop a change, run only the tests that cover it: the tests of each package that you changed and the tests that you added. For example, run one behavior case:

```bash
go test ./internal/vex -run 'TestBehaviorFixtures/reachable/interface-dispatch'
```

### Behavior cases

Each change to analysis results needs a behavior case. Follow [`internal/vex/testdata/README.md`](internal/vex/testdata/README.md) to add one. For a bug, make sure that the case fails before the fix.

### Performance budgets

Each change to the analyzer must stay within the performance budgets. Follow [`internal/analyze/README.md`](internal/analyze/README.md) to check and update them.

