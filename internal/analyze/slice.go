package analyze

import (
	"bytes"
	"fmt"
	"go/token"
	"go/types"
	"maps"
	"runtime/debug"
	"slices"
	"sort"
	"strings"

	"golang.org/x/tools/go/callgraph/cha"
	"golang.org/x/tools/go/ssa"
)

const (
	maxSummaryFiles    = 500
	maxSummaryPackages = 64
)

type functionSummary struct {
	edges         map[string]map[string]bool
	references    map[string]map[string]bool
	packageOf     map[string]string
	methods       map[string]map[string]bool
	invokeKeys    map[string]map[string]bool
	addressTaken  map[string]map[string]bool
	dynamicKeys   map[string]map[string]bool
	invokedFields map[string]bool
	invokedParams map[string]map[int]bool
	targetIDs     map[string][]string
	targetSets    map[string]map[string]bool
	// proved has the callees of functions whose interface and dynamic calls
	// the refined call graph resolves.
	proved map[string]map[string]bool
}

type callbackSummary struct {
	invokedFields map[string]bool
	invokedParams map[string]map[int]bool
}

// summarySlice keeps the function summary between the analysis rounds. Each
// round refines the summary with the callees that the refined call graph
// proves.
type summarySlice struct {
	summary     *functionSummary
	source      string
	environment []string
	meta        *metadata
	eligible    map[string]bool
	summarized  map[string]bool
	entries     []string
	targets     []symbolTarget
}

func newSummarySlice(source string, environment []string, meta *metadata, eligible map[string]bool, targets []symbolTarget) (*summarySlice, error) {
	s := &summarySlice{
		summary:     newFunctionSummary(targets),
		source:      source,
		environment: environment,
		meta:        meta,
		eligible:    eligible,
		summarized:  summaryPackages(meta, eligible),
		entries:     []string{meta.root.PkgPath + ".main", meta.root.PkgPath + ".init"},
		targets:     targets,
	}
	if err := s.summary.addPackages(source, environment, meta, s.summarized); err != nil {
		return nil, err
	}
	if err := s.expand(); err != nil {
		return nil, err
	}
	return s, nil
}

// expand summarizes more packages until every target has a path or no
// reachable function is left without a summary. A package that does not
// import a target package can still call target code through an interface or
// a function value, for example a plugin host that starts components.
func (s *summarySlice) expand() error {
	for !s.summary.reachesAll(s.entries, s.targets) {
		frontier := s.summary.frontierPackages(s.entries, s.summarized, s.meta)
		if len(frontier) == 0 {
			return nil
		}
		if err := s.summary.addPackages(s.source, s.environment, s.meta, frontier); err != nil {
			return err
		}
		maps.Copy(s.summarized, frontier)
	}
	return nil
}

// refine replaces the interface and dynamic calls of the functions in proved
// with the callees that the refined call graph resolves. A summary path that
// the refined call graph refutes then gives way to the next path.
func (s *summarySlice) refine(proved map[string]map[string]bool) error {
	s.summary.proved = proved
	return s.expand()
}

func (s *summarySlice) candidates() map[string]bool {
	summary := s.summary
	candidates := map[string]bool{s.meta.root.PkgPath: true}
	for _, target := range s.targets {
		candidates[target.packagePath] = true
		targetID := target.packagePath + "." + target.symbol
		for mode := range 3 {
			path := summary.shortestPath(s.entries, targetID, mode)
			if len(path) == 0 {
				continue
			}
			for _, id := range path {
				if s.eligible[summary.packageOf[id]] || mode == 2 && s.meta.packages[summary.packageOf[id]] != nil {
					candidates[summary.packageOf[id]] = true
				}
				// A static callee of a path function can produce the value of a
				// later interface or dynamic call on the path, for example a
				// factory method. The refined call graph needs its body. Standard
				// library bodies add interface calls such as io.Writer.Write that
				// the class hierarchy fallback resolves to unrelated methods.
				for callee := range summary.edges[id] {
					if pkgPath := summary.packageOf[callee]; s.summarized[pkgPath] && !isStdlib(s.meta, pkgPath) {
						candidates[pkgPath] = true
					}
				}
			}
			break
		}
	}
	return candidates
}

func (s *summarySlice) callbacks() *callbackSummary {
	return &callbackSummary{
		invokedFields: s.summary.invokedFields,
		invokedParams: s.summary.invokedParams,
	}
}

func summaryPackages(meta *metadata, eligible map[string]bool) map[string]bool {
	result := make(map[string]bool, len(eligible))
	for path := range eligible {
		result[path] = true
		for _, imported := range meta.packages[path].imports {
			if meta.packages[imported] != nil {
				result[imported] = true
			}
		}
	}
	return result
}

func newFunctionSummary(targets []symbolTarget) *functionSummary {
	summary := &functionSummary{
		edges:         make(map[string]map[string]bool),
		references:    make(map[string]map[string]bool),
		packageOf:     make(map[string]string),
		methods:       make(map[string]map[string]bool),
		invokeKeys:    make(map[string]map[string]bool),
		addressTaken:  make(map[string]map[string]bool),
		dynamicKeys:   make(map[string]map[string]bool),
		invokedFields: make(map[string]bool),
		invokedParams: make(map[string]map[int]bool),
		targetIDs:     make(map[string][]string),
		targetSets:    make(map[string]map[string]bool),
	}
	for _, target := range targets {
		id := target.packagePath + "." + target.symbol
		summary.targetIDs[target.packagePath] = append(summary.targetIDs[target.packagePath], id)
		summary.targetSets[target.packagePath] = map[string]bool{target.packagePath: true}
		summary.packageOf[id] = target.packagePath
	}
	return summary
}

func summaryBatches(meta *metadata, candidates map[string]bool) []map[string]bool {
	paths := make([]string, 0, len(candidates))
	for path := range candidates {
		paths = append(paths, path)
	}
	sort.Strings(paths)

	var batches []map[string]bool
	batch := make(map[string]bool)
	files := 0
	for _, path := range paths {
		weight := len(meta.packages[path].pkg.CompiledGoFiles)
		if weight == 0 {
			weight = 1
		}
		if len(batch) > 0 && (len(batch) >= maxSummaryPackages || files+weight > maxSummaryFiles) {
			batches = append(batches, batch)
			batch = make(map[string]bool)
			files = 0
		}
		batch[path] = true
		files += weight
	}
	if len(batch) > 0 {
		batches = append(batches, batch)
	}
	return batches
}

func (s *functionSummary) addBatch(source string, environment []string, candidates map[string]bool) error {
	built, err := buildSSA(source, candidates, environment)
	if err != nil {
		return err
	}
	graph := cha.CallGraph(built.program)
	for fn := range graph.Nodes {
		id, packagePath, ok := summaryFunction(fn)
		if !ok || !candidates[packagePath] {
			continue
		}
		s.packageOf[id] = packagePath
		if fn.Signature != nil && fn.Signature.Recv() != nil {
			key := methodSummaryKey(fn.Name(), fn.Signature)
			addStringSet(s.methods, key, id)
		}
		for _, block := range fn.Blocks {
			for _, instruction := range block.Instrs {
				s.addInstruction(id, fn, instruction)
			}
		}
	}
	return nil
}

func (s *functionSummary) addInstruction(caller string, fn *ssa.Function, instruction ssa.Instruction) {
	if closure, ok := instruction.(*ssa.MakeClosure); ok {
		if fn, ok := closure.Fn.(*ssa.Function); ok {
			s.addFunctionReference(caller, fn)
		}
	}
	var operands [10]*ssa.Value
	values := make([]ssa.Value, 0, len(operands))
	for _, operand := range instruction.Operands(operands[:0]) {
		if operand == nil || *operand == nil {
			continue
		}
		values = append(values, *operand)
		if fn, ok := (*operand).(*ssa.Function); ok {
			s.addFunctionReference(caller, fn)
		}
	}
	if value, ok := instruction.(ssa.Value); ok && strings.Contains(types.TypeString(value.Type(), packageQualifier), "unsafe.Pointer") {
		s.addTargetValueEdges(caller, values)
	}

	call, ok := instruction.(ssa.CallInstruction)
	if !ok {
		return
	}
	common := call.Common()
	if callee := common.StaticCallee(); callee != nil {
		s.addFunctionEdge(caller, callee)
		packagePath, _ := functionName(callee)
		if packagePath == "reflect" || packagePath == "unsafe" {
			s.addTargetValueEdges(caller, append([]ssa.Value{common.Value}, common.Args...))
		}
		return
	}
	if common.IsInvoke() && common.Method != nil {
		key := methodSummaryKey(common.Method.Name(), common.Signature())
		addStringSet(s.invokeKeys, caller, key)
		return
	}
	if _, ok := common.Value.(*ssa.Builtin); ok {
		return
	}
	for key := range calledFieldSummaryKeys(common.Value, make(map[ssa.Value]bool)) {
		s.invokedFields[key] = true
	}
	for index := range calledParameterIndexes(common.Value, fn.Params, make(map[ssa.Value]bool)) {
		addIntSet(s.invokedParams, caller, index)
	}
	key := signatureSummaryKey(common.Signature())
	addStringSet(s.dynamicKeys, caller, key)
}

func calledParameterIndexes(value ssa.Value, params []*ssa.Parameter, seen map[ssa.Value]bool) map[int]bool {
	indexes := make(map[int]bool)
	addCalledParameterIndexes(value, params, seen, indexes)
	return indexes
}

func addCalledParameterIndexes(value ssa.Value, params []*ssa.Parameter, seen map[ssa.Value]bool, indexes map[int]bool) {
	if value == nil || seen[value] {
		return
	}
	seen[value] = true
	switch value := value.(type) {
	case *ssa.Parameter:
		for index, param := range params {
			if value == param {
				indexes[index] = true
				return
			}
		}
	case *ssa.MakeInterface:
		addCalledParameterIndexes(value.X, params, seen, indexes)
	case *ssa.ChangeInterface:
		addCalledParameterIndexes(value.X, params, seen, indexes)
	case *ssa.ChangeType:
		addCalledParameterIndexes(value.X, params, seen, indexes)
	case *ssa.Convert:
		addCalledParameterIndexes(value.X, params, seen, indexes)
	case *ssa.Phi:
		for _, edge := range value.Edges {
			addCalledParameterIndexes(edge, params, seen, indexes)
		}
	}
}

func calledFieldSummaryKeys(value ssa.Value, seen map[ssa.Value]bool) map[string]bool {
	keys := make(map[string]bool)
	addCalledFieldSummaryKeys(value, seen, keys)
	return keys
}

func addCalledFieldSummaryKeys(value ssa.Value, seen map[ssa.Value]bool, keys map[string]bool) {
	if value == nil || seen[value] {
		return
	}
	seen[value] = true
	switch value := value.(type) {
	case *ssa.Field:
		if key := fieldValueSummaryKey(value.X, value.Field); key != "" {
			keys[key] = true
		}
	case *ssa.UnOp:
		if value.Op == token.MUL {
			if field, ok := value.X.(*ssa.FieldAddr); ok {
				if key := fieldSummaryKey(field); key != "" {
					keys[key] = true
				}
			}
		}
	case *ssa.MakeInterface:
		addCalledFieldSummaryKeys(value.X, seen, keys)
	case *ssa.ChangeInterface:
		addCalledFieldSummaryKeys(value.X, seen, keys)
	case *ssa.ChangeType:
		addCalledFieldSummaryKeys(value.X, seen, keys)
	case *ssa.Convert:
		addCalledFieldSummaryKeys(value.X, seen, keys)
	case *ssa.Phi:
		for _, edge := range value.Edges {
			addCalledFieldSummaryKeys(edge, seen, keys)
		}
	}
}

func fieldSummaryKey(field *ssa.FieldAddr) string {
	return fieldValueSummaryKey(field.X, field.Field)
}

func fieldValueSummaryKey(value ssa.Value, fieldIndex int) string {
	typeKey := namedTypeKey(value.Type(), nil)
	if typeKey == "" {
		return ""
	}
	valueType := types.Unalias(value.Type())
	if pointer, ok := valueType.(*types.Pointer); ok {
		valueType = types.Unalias(pointer.Elem())
	}
	named, ok := valueType.(*types.Named)
	if !ok {
		return ""
	}
	structure, ok := named.Underlying().(*types.Struct)
	if !ok || fieldIndex < 0 || fieldIndex >= structure.NumFields() {
		return ""
	}
	member := structure.Field(fieldIndex)
	if _, ok := types.Unalias(member.Type()).Underlying().(*types.Signature); !ok {
		return ""
	}
	return typeKey + "\x00" + member.Name()
}

func (s *functionSummary) addFunctionEdge(caller string, callee *ssa.Function) {
	id, packagePath, ok := summaryFunction(callee)
	if !ok {
		return
	}
	s.packageOf[id] = packagePath
	addStringEdge(s.edges, caller, id)
}

func (s *functionSummary) addFunctionReference(caller string, fn *ssa.Function) {
	id, packagePath, ok := summaryFunction(fn)
	if !ok {
		return
	}
	s.packageOf[id] = packagePath
	addStringEdge(s.references, caller, id)
	key := signatureSummaryKey(fn.Signature)
	addStringSet(s.addressTaken, key, id)
}

func (s *functionSummary) addTargetValueEdges(caller string, values []ssa.Value) {
	for packagePath, targetSet := range s.targetSets {
		for _, value := range values {
			if value != nil && valueContainsPackageType(value, targetSet) {
				for _, target := range s.targetIDs[packagePath] {
					addStringEdge(s.references, caller, target)
				}
				break
			}
		}
	}
}

func (s *functionSummary) shortestPath(starts []string, target string, mode int) []string {
	seen := make(map[string]bool)
	previous := make(map[string]string)
	queue := append([]string(nil), starts...)
	for _, start := range starts {
		seen[start] = true
	}
	for len(queue) > 0 {
		current := queue[0]
		queue = queue[1:]
		if current == target {
			return reconstructSummaryPath(previous, current)
		}
		for _, id := range s.successors(current, mode) {
			if seen[id] {
				continue
			}
			seen[id] = true
			previous[id] = current
			queue = append(queue, id)
		}
	}
	return nil
}

// successors gives the sorted callees of a summary function. Mode 0 follows
// static calls, mode 1 adds function references and mode 2 adds interface and
// dynamic calls.
func (s *functionSummary) successors(current string, mode int) []string {
	next := make(map[string]bool)
	for id := range s.edges[current] {
		next[id] = true
	}
	if mode >= 1 {
		for id := range s.references[current] {
			next[id] = true
		}
	}
	if callees, ok := s.proved[current]; ok && mode >= 2 {
		for id := range callees {
			next[id] = true
		}
	} else if mode >= 2 {
		for key := range s.invokeKeys[current] {
			for id := range s.methods[key] {
				next[id] = true
			}
		}
		for key := range s.dynamicKeys[current] {
			for id := range s.addressTaken[key] {
				next[id] = true
			}
		}
	}
	ids := slices.Sorted(maps.Keys(next))
	return ids
}

func (s *functionSummary) addPackages(source string, environment []string, meta *metadata, paths map[string]bool) error {
	for _, batch := range summaryBatches(meta, paths) {
		if err := s.addBatch(source, environment, batch); err != nil {
			return fmt.Errorf("build function summary: %w", err)
		}
		debug.FreeOSMemory()
	}
	return nil
}

func (s *functionSummary) reachesAll(starts []string, targets []symbolTarget) bool {
	for _, target := range targets {
		if len(s.shortestPath(starts, target.packagePath+"."+target.symbol, 2)) == 0 {
			return false
		}
	}
	return true
}

// frontierPackages finds the source packages of functions that the summary
// reaches from starts but does not describe. The calls that these functions
// make are unknown until their packages are summarized. Standard library
// packages are not part of the frontier because each of them leads to more
// standard library packages and the expansion then summarizes most of the
// standard library.
func (s *functionSummary) frontierPackages(starts []string, summarized map[string]bool, meta *metadata) map[string]bool {
	frontier := make(map[string]bool)
	seen := make(map[string]bool, len(starts))
	queue := slices.Clone(starts)
	for _, start := range starts {
		seen[start] = true
	}
	for len(queue) > 0 {
		current := queue[0]
		queue = queue[1:]
		if pkgPath := s.packageOf[current]; !summarized[pkgPath] && meta.packages[pkgPath] != nil && !isStdlib(meta, pkgPath) {
			frontier[pkgPath] = true
		}
		for _, id := range s.successors(current, 2) {
			if !seen[id] {
				seen[id] = true
				queue = append(queue, id)
			}
		}
	}
	return frontier
}

func isStdlib(meta *metadata, pkgPath string) bool {
	info := meta.packages[pkgPath]
	stdlib := info != nil && info.pkg.Module == nil
	return stdlib
}

func reconstructSummaryPath(previous map[string]string, last string) []string {
	path := []string{last}
	for previous[last] != "" {
		last = previous[last]
		path = append(path, last)
	}
	slices.Reverse(path)
	return path
}

func summaryFunction(fn *ssa.Function) (string, string, bool) {
	packagePath, symbol := functionName(fn)
	if packagePath == "" || symbol == "" {
		return "", "", false
	}
	return packagePath + "." + symbol, packagePath, true
}

func methodSummaryKey(name string, signature *types.Signature) string {
	return name + "\x00" + signatureSummaryKey(signature)
}

// signatureSummaryKey uses only the parameter and result types. An interface
// method and its implementations can use different parameter names.
func signatureSummaryKey(signature *types.Signature) string {
	if signature == nil {
		return ""
	}
	var key bytes.Buffer
	writeTupleTypes(&key, signature.Params())
	if signature.Variadic() {
		key.WriteString("...")
	}
	key.WriteString(" -> ")
	writeTupleTypes(&key, signature.Results())
	return key.String()
}

func writeTupleTypes(key *bytes.Buffer, tuple *types.Tuple) {
	for i := range tuple.Len() {
		if i > 0 {
			key.WriteString(", ")
		}
		types.WriteType(key, tuple.At(i).Type(), packageQualifier)
	}
}

func packageQualifier(pkg *types.Package) string {
	if pkg == nil {
		return ""
	}
	return pkg.Path()
}

func addStringEdge(graph map[string]map[string]bool, from, to string) {
	if graph[from] == nil {
		graph[from] = make(map[string]bool)
	}
	graph[from][to] = true
}

func addStringSet(index map[string]map[string]bool, key, value string) {
	if key == "" {
		return
	}
	if index[key] == nil {
		index[key] = make(map[string]bool)
	}
	index[key][value] = true
}

func addIntSet(index map[string]map[int]bool, key string, value int) {
	if key == "" {
		return
	}
	if index[key] == nil {
		index[key] = make(map[int]bool)
	}
	index[key][value] = true
}
