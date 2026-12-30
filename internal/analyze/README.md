# Performance budgets

`TestRunBudget` in `budget_test.go` keeps the cost of an analysis under control. It generates small programs with shapes that are expensive to analyze, such as plugin hosts, long call chains and many methods with the same name, and runs `analyze.Run` once on each. The test fails when the number of allocations or the allocated bytes exceed the budget of a program by more than 5%. These counts do not depend on the machine or the number of CPUs, so the test gives the same result everywhere. Time is not part of the check because it depends on the machine.

Run the budget test:

```bash
go test -run TestRunBudget -v ./internal/analyze
```

The test is skipped with `-short` because each program loads part of the standard library.

## Update the budgets

The counts change with the Go version and with dependencies such as `golang.org/x/tools`, and a change to the analyzer can make an analysis more expensive on purpose. In these cases, update the budgets in `budgetPrograms`:

1. Run the budget test five times with `-count=1 -v`. Each subtest logs its measured `mallocs` and `bytes`.
2. Set each budget to the highest value measured, rounded up.
3. Explain the reason for a higher budget in the commit message.

## Compare timings

`BenchmarkRun` runs the same programs and reports time and memory. To compare two commits on the same machine, run the benchmark on both and compare the results with [`benchstat`](https://pkg.go.dev/golang.org/x/perf/cmd/benchstat), which is pinned in `tools/go.mod`:

```bash
go test -run '^$' -bench BenchmarkRun -count 10 ./internal/analyze > old.txt
# Check out the other commit.
go test -run '^$' -bench BenchmarkRun -count 10 ./internal/analyze > new.txt
go tool -modfile=tools/go.mod benchstat old.txt new.txt
```
