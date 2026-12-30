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
   ```

3. Update `golang.org/x/tools` and `golang.org/x/mod` to their latest versions. The `go/packages` and `go/ssa` packages must support the language version of the analyzed source:

   ```bash
   go get golang.org/x/tools@latest golang.org/x/mod@latest
   go mod tidy
   ```

## Testing

Each change to analysis results needs a behavior case. Follow `internal/vex/testdata/README.md` to add one. For a bug, make sure that the case fails before the fix.

During normal work, run only the tests that the change affects and the tests that it adds. For example, run one behavior fixture:

```bash
go test ./internal/vex -run 'TestBehaviorFixtures/reachable/interface-dispatch'
```

Before you commit or open a pull request, run the full regression check:

```bash
go vet ./...
go test -count=1 ./...
```

