package analyze

import (
	"go/types"
	"maps"

	"golang.org/x/tools/go/callgraph"
	"golang.org/x/tools/go/ssa"
)

// untrackedTargets finds the target symbols in keys that code without a body
// can call. Such code can call a target symbol in two ways. It can call it
// statically if its package imports a target package. It can also call it
// through a value that it gets from the analyzed code, for example a value of
// a type with a method that calls the target symbol. A value that is stored
// in memory counts as lost to keep the check conservative.
func untrackedTargets(program *ssa.Program, reachable map[*ssa.Function]bool, graph, chaGraph *callgraph.Graph, eligible map[string]bool, keys map[string]bool) map[string]bool {
	untracked := make(map[string]bool)
	if len(keys) == 0 {
		return untracked
	}
	if callsEligibleWithoutBody(reachable, graph, eligible) {
		for key := range keys {
			untracked[key] = true
		}
		return untracked
	}
	uses := functionValueUses(reachable)
	for key := range keys {
		tracker := &valueTracker{
			program:   program,
			graph:     graph,
			eligible:  eligible,
			reachable: reachable,
			uses:      uses,
			callers:   targetCallers(chaGraph, key),
			types:     make(map[string]bool),
			functions: make(map[*ssa.Function]bool),
		}
		if tracker.losesTargetValue() {
			untracked[key] = true
		}
	}
	return untracked
}

// callsEligibleWithoutBody reports if a reachable function calls a function
// without a body in a package that imports a target package.
func callsEligibleWithoutBody(reachable map[*ssa.Function]bool, graph *callgraph.Graph, eligible map[string]bool) bool {
	for fn := range reachable {
		node := graph.Nodes[fn]
		if node == nil {
			continue
		}
		for _, edge := range node.Out {
			callee := edge.Callee.Func
			pkgPath, _ := functionName(callee)
			if len(callee.Blocks) == 0 && eligible[pkgPath] {
				return true
			}
		}
	}
	return false
}

// targetCallers finds the functions that can call the target symbol key in
// graph, directly or through other functions. The target symbol is part of
// the result.
func targetCallers(graph *callgraph.Graph, key string) map[*ssa.Function]bool {
	callers := make(map[*ssa.Function]bool)
	var queue []*callgraph.Node
	for fn, node := range graph.Nodes {
		pkgPath, symbol := functionName(fn)
		if pkgPath+"\x00"+symbol == key {
			callers[fn] = true
			queue = append(queue, node)
		}
	}
	for len(queue) > 0 {
		node := queue[0]
		queue = queue[1:]
		for _, edge := range node.In {
			if caller := edge.Caller.Func; !callers[caller] {
				callers[caller] = true
				queue = append(queue, edge.Caller)
			}
		}
	}
	return callers
}

// functionValueUses finds the instructions of reachable functions that use a
// function as a value. A static call of a function is not such a use.
func functionValueUses(reachable map[*ssa.Function]bool) map[*ssa.Function][]ssa.Instruction {
	uses := make(map[*ssa.Function][]ssa.Instruction)
	var operands [10]*ssa.Value
	for fn := range reachable {
		for _, block := range fn.Blocks {
			for _, instruction := range block.Instrs {
				values := instruction.Operands(operands[:0])
				if call, ok := instruction.(ssa.CallInstruction); ok {
					values = values[:0]
					for i := range call.Common().Args {
						values = append(values, &call.Common().Args[i])
					}
				}
				for _, value := range values {
					if used, ok := (*value).(*ssa.Function); ok {
						uses[used] = append(uses[used], instruction)
					}
				}
			}
		}
	}
	return uses
}

// valueTracker follows the values that can call one target symbol. The
// caches types and functions keep only final answers. An answer that depends
// on a question that is still open is not final. losesTargetValue asks such a
// question again in the next pass.
type valueTracker struct {
	program   *ssa.Program
	graph     *callgraph.Graph
	eligible  map[string]bool
	reachable map[*ssa.Function]bool
	uses      map[*ssa.Function][]ssa.Instruction
	callers   map[*ssa.Function]bool
	types     map[string]bool
	functions map[*ssa.Function]bool
	open      map[any]bool
	seen      map[ssa.Value]bool
	lostTrack map[*ssa.Function]bool
	partial   bool
}

// losesTargetValue reports if a value that can call the target symbol goes
// from a reachable function to code without a body or to memory. It asks again
// while a pass finds new producers and used an answer that was not final.
func (t *valueTracker) losesTargetValue() bool {
	for {
		t.open = make(map[any]bool)
		t.seen = make(map[ssa.Value]bool)
		t.lostTrack = make(map[*ssa.Function]bool)
		t.partial = false
		maps.DeleteFunc(t.types, func(_ string, produces bool) bool { return !produces })
		maps.DeleteFunc(t.functions, func(_ *ssa.Function, produces bool) bool { return !produces })
		producers := len(t.types) + len(t.functions)
		if t.losesOnce() {
			return true
		}
		found := countTrue(t.types) + countTrue(t.functions)
		if !t.partial || found == producers {
			return false
		}
	}
}

func countTrue[K comparable](values map[K]bool) int {
	count := 0
	for _, value := range values {
		if value {
			count++
		}
	}
	return count
}

func (t *valueTracker) losesOnce() bool {
	for fn := range t.reachable {
		for _, block := range fn.Blocks {
			for _, instruction := range block.Instrs {
				if t.losesInstruction(instruction) {
					return true
				}
			}
		}
	}
	for fn := range t.uses {
		if t.producesTarget(fn) && t.losesFunction(fn) {
			return true
		}
	}
	return false
}

func (t *valueTracker) losesInstruction(instruction ssa.Instruction) bool {
	if call, ok := instruction.(ssa.CallInstruction); ok {
		callee := call.Common().StaticCallee()
		if callee != nil && len(callee.Blocks) == 0 {
			for _, argument := range call.Common().Args {
				if t.typeProducesTarget(argument.Type()) {
					return true
				}
			}
		}
	}
	if conversion, ok := instruction.(*ssa.MakeInterface); ok {
		lost := t.typeProducesTarget(conversion.X.Type()) && t.loses(conversion)
		return lost
	}
	return false
}

// producesTarget reports if fn can call the target symbol or can create a
// value that calls it. A function without a body counts if its package
// imports a target package.
func (t *valueTracker) producesTarget(fn *ssa.Function) bool {
	if produces, ok := t.functions[fn]; ok {
		return produces
	}
	pkgPath, _ := functionName(fn)
	if t.callers[fn] || len(fn.Blocks) == 0 && t.eligible[pkgPath] {
		t.functions[fn] = true
		return true
	}
	if t.open[fn] {
		t.partial = true
		return false
	}
	t.open[fn] = true
	defer delete(t.open, fn)

	var operands [10]*ssa.Value
	for _, block := range fn.Blocks {
		for _, instruction := range block.Instrs {
			if conversion, ok := instruction.(*ssa.MakeInterface); ok && t.typeProducesTarget(conversion.X.Type()) {
				t.functions[fn] = true
				return true
			}
			for _, operand := range instruction.Operands(operands[:0]) {
				if used, ok := (*operand).(*ssa.Function); ok && used != fn && t.producesTarget(used) {
					t.functions[fn] = true
					return true
				}
			}
		}
	}
	if !t.partial {
		t.functions[fn] = false
	}
	return false
}

// typeProducesTarget reports if a method of valueType can call the target
// symbol or create a value that calls it.
func (t *valueTracker) typeProducesTarget(valueType types.Type) bool {
	if _, ok := valueType.Underlying().(*types.Interface); ok {
		return false
	}
	key := types.TypeString(valueType, nil)
	if produces, ok := t.types[key]; ok {
		return produces
	}
	if t.open[key] {
		t.partial = true
		return false
	}
	t.open[key] = true
	defer delete(t.open, key)

	methods := t.program.MethodSets.MethodSet(valueType)
	for i := range methods.Len() {
		if t.methodProducesTarget(methods.At(i)) {
			t.types[key] = true
			return true
		}
	}
	if !t.partial {
		t.types[key] = false
	}
	return false
}

// methodProducesTarget reports if the method of selection can call the target
// symbol or create a value that calls it. The program has no function for a
// method of a package that it does not contain. Such a method counts if its
// package imports a target package.
func (t *valueTracker) methodProducesTarget(selection *types.Selection) bool {
	pkg := selection.Obj().Pkg()
	if pkg == nil {
		return false
	}
	if t.program.ImportedPackage(pkg.Path()) == nil {
		produces := t.eligible[pkg.Path()]
		return produces
	}
	fn := t.program.MethodValue(selection)
	produces := fn != nil && t.producesTarget(fn)
	return produces
}

// losesFunction reports if the value of fn goes to code without a body or to
// memory. Code without a body can then call fn and get its results.
func (t *valueTracker) losesFunction(fn *ssa.Function) bool {
	if lost, ok := t.lostTrack[fn]; ok {
		return lost
	}
	t.lostTrack[fn] = false
	for _, use := range t.uses[fn] {
		lost := false
		if closure, ok := use.(*ssa.MakeClosure); ok && closure.Fn == fn {
			lost = t.loses(closure)
		} else {
			lost = t.losesUse(use, fn)
		}
		if lost {
			t.lostTrack[fn] = true
			return true
		}
	}
	return false
}

// loses reports if value goes to code without a body or to memory. It
// follows the value into callees with a body and back to the callers of a
// function that returns it.
func (t *valueTracker) loses(value ssa.Value) bool {
	if t.seen[value] {
		return false
	}
	t.seen[value] = true
	referrers := value.Referrers()
	if referrers == nil {
		return false
	}
	for _, referrer := range *referrers {
		if t.losesUse(referrer, value) {
			return true
		}
	}
	return false
}

// losesUse reports if instruction gives value to code without a body or to
// memory.
func (t *valueTracker) losesUse(instruction ssa.Instruction, value ssa.Value) bool {
	lost := false
	switch instruction := instruction.(type) {
	case ssa.CallInstruction:
		lost = t.losesArgument(instruction, value)
	case *ssa.Return:
		lost = t.losesResult(instruction.Parent())
	case *ssa.Store:
		lost = instruction.Val == value
	case *ssa.MapUpdate, *ssa.Send, *ssa.Panic, *ssa.MakeClosure:
		lost = true
	case *ssa.MakeInterface, *ssa.ChangeInterface, *ssa.ChangeType, *ssa.Convert, *ssa.Phi, *ssa.TypeAssert, *ssa.Extract, *ssa.Slice:
		lost = t.loses(instruction.(ssa.Value))
	}
	return lost
}

// losesArgument reports if value gets lost as an argument of call. A value
// that is only the called function or the receiver of an interface call stays
// in the analyzed code.
func (t *valueTracker) losesArgument(call ssa.CallInstruction, value ssa.Value) bool {
	common := call.Common()
	offset := 0
	if common.IsInvoke() {
		offset = 1
	}
	node := t.graph.Nodes[call.Parent()]
	for index, argument := range common.Args {
		if argument != value {
			continue
		}
		resolved := false
		if node != nil {
			for _, edge := range node.Out {
				if edge.Site != call {
					continue
				}
				resolved = true
				callee := edge.Callee.Func
				if len(callee.Blocks) == 0 || index+offset >= len(callee.Params) {
					return true
				}
				if t.loses(callee.Params[index+offset]) {
					return true
				}
			}
		}
		if !resolved {
			return true
		}
	}
	return false
}

// losesResult reports if a result of fn gets lost. Code without a body gets
// the results if it can call fn.
func (t *valueTracker) losesResult(fn *ssa.Function) bool {
	if t.losesFunction(fn) {
		return true
	}
	node := t.graph.Nodes[fn]
	if node == nil {
		return false
	}
	for _, edge := range node.In {
		if result := edge.Site.Value(); result != nil && t.loses(result) {
			return true
		}
	}
	return false
}
