package analyze_test

import (
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/samuelvl/govulnreach/internal/advisory"
	"github.com/samuelvl/govulnreach/internal/analyze"
)

// budgetTolerance absorbs the small variation of the allocation counters of
// the Go runtime between runs of the same analysis.
const budgetTolerance = 0.05

// The budgets are the highest counts measured with the Go version in go.mod,
// rounded up.
var budgetPrograms = []struct {
	name           string
	generate       func(tb testing.TB, dir string)
	wantMaxMallocs uint64
	wantMaxBytes   uint64
}{
	{name: "plugin host with 10 reachable plugins", generate: pluginHost(10, true), wantMaxMallocs: 190_000, wantMaxBytes: 24_000_000},
	{name: "plugin host with 40 reachable plugins", generate: pluginHost(40, true), wantMaxMallocs: 263_000, wantMaxBytes: 28_700_000},
	{name: "plugin host with 10 unreachable plugins", generate: pluginHost(10, false), wantMaxMallocs: 147_000, wantMaxBytes: 19_200_000},
	{name: "plugin host with 40 unreachable plugins", generate: pluginHost(40, false), wantMaxMallocs: 190_000, wantMaxBytes: 22_700_000},
	{name: "call chain of 10 packages", generate: callChain(10), wantMaxMallocs: 267_000, wantMaxBytes: 24_000_000},
	{name: "call chain of 40 packages", generate: callChain(40), wantMaxMallocs: 304_000, wantMaxBytes: 26_100_000},
	{name: "program with 10 writers of the same method", generate: sameMethodWriters(10), wantMaxMallocs: 664_000, wantMaxBytes: 53_000_000},
	{name: "program with 40 writers of the same method", generate: sameMethodWriters(40), wantMaxMallocs: 707_000, wantMaxBytes: 56_500_000},
}

func TestRunBudget(t *testing.T) {
	if testing.Short() {
		t.Skip("the budget test loads the standard library for each program")
	}
	for _, tt := range budgetPrograms {
		t.Run(tt.name+" stays within the budget", func(t *testing.T) {
			source := t.TempDir()
			tt.generate(t, source)

			mallocs, bytes := measureRun(t, source)
			t.Logf("mallocs = %d, bytes = %d", mallocs, bytes)

			if limit := withTolerance(tt.wantMaxMallocs); mallocs > limit {
				t.Errorf("mallocs = %d, want at most %d (budget %d)", mallocs, limit, tt.wantMaxMallocs)
			}

			if limit := withTolerance(tt.wantMaxBytes); bytes > limit {
				t.Errorf("bytes = %d, want at most %d (budget %d)", bytes, limit, tt.wantMaxBytes)
			}
		})
	}
}

func BenchmarkRun(b *testing.B) {
	for _, program := range budgetPrograms {
		b.Run(program.name, func(b *testing.B) {
			source := b.TempDir()
			program.generate(b, source)
			adv := budgetAdvisory()
			b.ReportAllocs()
			for b.Loop() {
				if _, err := analyze.Run(analyze.Options{Source: source, Package: "."}, adv); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}

func measureRun(t *testing.T, source string) (mallocs, bytes uint64) {
	t.Helper()
	adv := budgetAdvisory()
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	_, err := analyze.Run(analyze.Options{Source: source, Package: "."}, adv)
	runtime.ReadMemStats(&after)
	if err != nil {
		t.Fatal(err)
	}
	mallocs = after.Mallocs - before.Mallocs
	bytes = after.TotalAlloc - before.TotalAlloc
	return mallocs, bytes
}

func withTolerance(budget uint64) uint64 {
	limit := uint64(float64(budget) * (1 + budgetTolerance))
	return limit
}

func budgetAdvisory() *advisory.Advisory {
	return &advisory.Advisory{
		ID: "GO-TEST-BUDGET",
		Affected: []advisory.Affected{{
			Module:  "example.com/vulnerable",
			Imports: []advisory.Import{{Path: "example.com/vulnerable/vuln", Symbols: []string{"Bad"}}},
		}},
	}
}

// pluginHost generates a host that starts plugin components through an
// interface. The host does not import the vulnerable package. If reachable is
// false, the plugins import the vulnerable package but do not call Bad.
func pluginHost(plugins int, reachable bool) func(testing.TB, string) {
	return func(tb testing.TB, dir string) {
		tb.Helper()
		writeModule(tb, dir)
		writeFile(tb, dir, "component/component.go", `package component

type Component interface{ Start() }

type Factory struct{ create func() Component }

func NewFactory(create func() Component) Factory { return Factory{create: create} }

func (f Factory) Create() Component { return f.create() }
`)
		writeFile(tb, dir, "host/host.go", `package host

import (
	"fmt"
	"net/http"

	"example.com/bench/component"
)

func Run(factories []component.Factory) {
	mux := http.NewServeMux()
	for i, factory := range factories {
		mux.Handle(fmt.Sprintf("/%d", i), http.NotFoundHandler())
		factory.Create().Start()
	}
}
`)
		writeFile(tb, dir, "runner/runner.go", `package runner

import (
	"example.com/bench/component"
	"example.com/bench/host"
)

func Run(factories []component.Factory) { host.Run(factories) }
`)
		call := "vuln.Safe()"
		if reachable {
			call = "vuln.Bad()"
		}
		var imports, factories strings.Builder
		for i := range plugins {
			writeFile(tb, dir, fmt.Sprintf("plugin%d/plugin.go", i), fmt.Sprintf(`package plugin%d

import (
	"example.com/bench/component"
	"example.com/vulnerable/vuln"
)

type plugin struct{}

func (plugin) Start() { %s }

func NewFactory() component.Factory {
	return component.NewFactory(func() component.Component { return plugin{} })
}
`, i, call))
			fmt.Fprintf(&imports, "\t\"example.com/bench/plugin%d\"\n", i)
			fmt.Fprintf(&factories, "\t\tplugin%d.NewFactory(),\n", i)
		}
		writeFile(tb, dir, "main.go", fmt.Sprintf(`package main

import (
	"example.com/bench/component"
	"example.com/bench/runner"
%s)

func main() {
	runner.Run([]component.Factory{
%s	})
}
`, imports.String(), factories.String()))
	}
}

// callChain generates a chain of static calls through packages. The last
// package calls Bad.
func callChain(packages int) func(testing.TB, string) {
	return func(tb testing.TB, dir string) {
		tb.Helper()
		writeModule(tb, dir)
		for i := range packages {
			next := "vuln.Bad()"
			imports := `"example.com/vulnerable/vuln"`
			if i < packages-1 {
				next = fmt.Sprintf("chain%d.Call(fmt.Sprint(value))", i+1)
				imports = fmt.Sprintf(`"example.com/bench/chain%d"`, i+1)
			}
			writeFile(tb, dir, fmt.Sprintf("chain%d/chain.go", i), fmt.Sprintf(`package chain%d

import (
	"fmt"

	%s
)

func Call(value string) {
	_ = fmt.Sprint(value)
	%s
}
`, i, imports, next))
		}
		writeFile(tb, dir, "main.go", `package main

import "example.com/bench/chain0"

func main() { chain0.Call("start") }
`)
	}
}

// sameMethodWriters generates writers that share the io.Writer method set.
// Only the first writer calls Bad and the standard library calls all of them
// through io.Writer.
func sameMethodWriters(writers int) func(testing.TB, string) {
	return func(tb testing.TB, dir string) {
		tb.Helper()
		writeModule(tb, dir)
		var imports, values strings.Builder
		for i := range writers {
			body := "return len(p), nil"
			vulnImport := ""
			if i == 0 {
				body = "vuln.Bad()\n\treturn len(p), nil"
				vulnImport = `import "example.com/vulnerable/vuln"`
			}
			writeFile(tb, dir, fmt.Sprintf("writer%d/writer.go", i), fmt.Sprintf(`package writer%d

%s

type Writer struct{}

func (Writer) Write(p []byte) (int, error) {
	%s
}
`, i, vulnImport, body))
			fmt.Fprintf(&imports, "\t\"example.com/bench/writer%d\"\n", i)
			fmt.Fprintf(&values, "\t\twriter%d.Writer{},\n", i)
		}
		writeFile(tb, dir, "main.go", fmt.Sprintf(`package main

import (
	"fmt"
	"io"

%s)

func main() {
	writers := []io.Writer{
%s	}
	for _, writer := range writers {
		fmt.Fprint(writer, "value")
	}
}
`, imports.String(), values.String()))
	}
}

// writeModule writes the go.mod file of the generated program and the
// vulnerable module that it requires.
func writeModule(tb testing.TB, dir string) {
	tb.Helper()
	goVersion := strings.TrimPrefix(runtime.Version(), "go")
	writeFile(tb, dir, "go.mod", fmt.Sprintf(`module example.com/bench

go %s

require example.com/vulnerable v0.1.0

replace example.com/vulnerable => ./vulnerable
`, goVersion))
	writeFile(tb, dir, "vulnerable/go.mod", fmt.Sprintf("module example.com/vulnerable\n\ngo %s\n", goVersion))
	writeFile(tb, dir, "vulnerable/vuln/vuln.go", `package vuln

func Bad() {}

func Safe() {}
`)
}

func writeFile(tb testing.TB, dir, name, content string) {
	tb.Helper()
	path := filepath.Join(dir, name)
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		tb.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		tb.Fatal(err)
	}
}
