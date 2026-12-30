package analyze

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
)

// maxSymbolLine is the longest line of go tool nm that textSymbols reads. The
// names of generic instantiations can be much longer than the 64 KiB default
// of bufio.Scanner.
const maxSymbolLine = 1 << 20

// linkedFunctions builds the selected main package and gives the functions of
// the packages pkgPaths that the linker keeps in the binary. The build turns
// off inlining because the linker drops a function when all of its callers
// inline it.
func linkedFunctions(options Options, pkgPaths map[string]bool) (functions map[string]bool, err error) {
	directory, err := os.MkdirTemp("", "govulnreach-link-")
	if err != nil {
		return nil, fmt.Errorf("link selected package: %w", err)
	}
	defer func() {
		if removeErr := os.RemoveAll(directory); removeErr != nil {
			err = errors.Join(err, fmt.Errorf("remove linked binary: %w", removeErr))
		}
	}()

	binary := filepath.Join(directory, "main")
	build := goCommand(options, "build", "-o", binary, "-gcflags=all=-l", options.Package)
	if output, err := build.CombinedOutput(); err != nil {
		return nil, fmt.Errorf("link selected package: %w: %s", err, strings.TrimSpace(string(output)))
	}

	nm := goCommand(options, "tool", "nm", binary)
	var stderr strings.Builder
	nm.Stderr = &stderr
	stdout, err := nm.StdoutPipe()
	if err != nil {
		return nil, fmt.Errorf("read linked symbols: %w", err)
	}
	if err := nm.Start(); err != nil {
		return nil, fmt.Errorf("read linked symbols: %w", err)
	}
	functions, readErr := textSymbols(stdout, pkgPaths)
	// Read the rest of the output so that go tool nm can exit after a read error.
	_, drainErr := io.Copy(io.Discard, stdout)
	if err := nm.Wait(); err != nil {
		return nil, fmt.Errorf("read linked symbols: %w: %s", err, strings.TrimSpace(stderr.String()))
	}
	if err := errors.Join(readErr, drainErr); err != nil {
		return nil, fmt.Errorf("read linked symbols: %w", err)
	}
	return functions, nil
}

func goCommand(options Options, arguments ...string) *exec.Cmd {
	command := exec.CommandContext(context.Background(), "go", arguments...)
	command.Dir = options.Source
	command.Env = options.environment
	return command
}

// textSymbols reads the names of the functions of the packages pkgPaths from
// the output of go tool nm. An instantiation of a generic function gets the
// name of the generic function.
func textSymbols(reader io.Reader, pkgPaths map[string]bool) (map[string]bool, error) {
	prefixes := make([][]byte, 0, len(pkgPaths))
	for pkgPath := range pkgPaths {
		prefixes = append(prefixes, []byte(pkgPath+"."))
	}
	symbols := make(map[string]bool)
	scanner := bufio.NewScanner(reader)
	scanner.Buffer(nil, maxSymbolLine)
	for scanner.Scan() {
		// A line has an address, a symbol type and a name. A line without an
		// address has no name after its symbol type.
		_, rest, _ := bytes.Cut(bytes.TrimSpace(scanner.Bytes()), []byte(" "))
		symbolType, name, ok := bytes.Cut(rest, []byte(" "))
		if !ok || !bytes.EqualFold(symbolType, []byte("T")) || !hasAnyPrefix(name, prefixes) {
			continue
		}
		symbols[withoutTypeArguments(string(name))] = true
	}
	if err := scanner.Err(); err != nil {
		return nil, err
	}
	return symbols, nil
}

func hasAnyPrefix(name []byte, prefixes [][]byte) bool {
	for _, prefix := range prefixes {
		if bytes.HasPrefix(name, prefix) {
			return true
		}
	}
	return false
}

func withoutTypeArguments(name string) string {
	if !strings.Contains(name, "[") {
		return name
	}
	var result strings.Builder
	depth := 0
	for _, r := range name {
		switch {
		case r == '[':
			depth++
		case r == ']' && depth > 0:
			depth--
		case depth == 0:
			result.WriteRune(r)
		}
	}
	stripped := result.String()
	return stripped
}

// linkedSymbol reports if functions contains symbol of the package pkgPath. A
// symbol of the form T.M also matches the method M with a pointer receiver.
func linkedSymbol(functions map[string]bool, pkgPath, symbol string) bool {
	if functions[pkgPath+"."+symbol] {
		return true
	}
	typeName, method, isMethod := strings.Cut(symbol, ".")
	pointerMethod := isMethod && functions[pkgPath+".(*"+typeName+")."+method]
	return pointerMethod
}
