// SPDX-FileCopyrightText: Copyright 2026 The SLSA Authors
// SPDX-License-Identifier: Apache-2.0

package eval

import (
	"fmt"
	"slices"
	"sync"

	"cel.dev/cel-go/cel"
	"cel.dev/cel-go/common/ast"
	"cel.dev/cel-go/common/operators"
	"cel.dev/cel-go/common/types"
)

// paramsVariable is the name expressions know the caller's parameters by.
const paramsVariable = "params"

// ParamRefs describes how a CEL expression uses the params variable.
type ParamRefs struct {
	// Read lists, sorted, the parameters whose value the expression
	// reads: params.name, params["name"], params.?name, params[?"name"].
	Read []string

	// Tested lists, sorted, the parameters the expression only asks
	// about: "name" in params and has(params.name). A parameter that is
	// tested and read is in both lists.
	Tested []string

	// Dynamic reports a use of params whose parameter cannot be told
	// from the expression: an index or membership test with a computed
	// key, or params passed around whole (params.size(), params == x).
	Dynamic bool
}

// Names returns, sorted and without duplicates, every parameter the
// expression reads or tests.
func (r *ParamRefs) Names() []string {
	names := slices.Concat(r.Read, r.Tested)
	slices.Sort(names)
	return slices.Compact(names)
}

// parseEnv returns the environment expressions are parsed in to study
// them. Parsing needs no variable or type declarations, only the syntax
// the evaluator's environments accept.
var parseEnv = sync.OnceValues(func() (*cel.Env, error) {
	return cel.NewEnv(cel.OptionalTypes())
})

// ParamReferences parses expression and reports how it uses params. It
// reads the expression's syntax tree, so a string that merely mentions
// params, or a method called on it, is not mistaken for a parameter.
//
// A comprehension that names its own variable params hides the caller's
// parameters inside it; its uses are reported all the same.
func ParamReferences(expression string) (*ParamRefs, error) {
	env, err := parseEnv()
	if err != nil {
		return nil, fmt.Errorf("building CEL parse env: %w", err)
	}
	parsed, issues := env.Parse(expression)
	if issues != nil && issues.Err() != nil {
		return nil, fmt.Errorf("parsing expression: %w", issues.Err())
	}

	w := &paramWalker{read: map[string]struct{}{}, tested: map[string]struct{}{}}
	w.visit(parsed.NativeRep().Expr())

	return &ParamRefs{
		Read:    sortedKeys(w.read),
		Tested:  sortedKeys(w.tested),
		Dynamic: w.dynamic,
	}, nil
}

// paramWalker collects the uses of params in a syntax tree.
type paramWalker struct {
	read    map[string]struct{}
	tested  map[string]struct{}
	dynamic bool
}

func (w *paramWalker) visit(e ast.Expr) {
	if e == nil {
		return
	}
	switch e.Kind() {
	case ast.IdentKind:
		// params reached on its own: the forms that name a parameter
		// are handled where they occur and never descend to here.
		if e.AsIdent() == paramsVariable {
			w.dynamic = true
		}
	case ast.SelectKind:
		sel := e.AsSelect()
		if isParams(sel.Operand()) {
			// has(params.name) parses to a test-only select.
			if sel.IsTestOnly() {
				w.tested[sel.FieldName()] = struct{}{}
			} else {
				w.read[sel.FieldName()] = struct{}{}
			}
			return
		}
		w.visit(sel.Operand())
	case ast.CallKind:
		w.visitCall(e.AsCall())
	case ast.ListKind:
		for _, el := range e.AsList().Elements() {
			w.visit(el)
		}
	case ast.MapKind:
		for _, entry := range e.AsMap().Entries() {
			me := entry.AsMapEntry()
			w.visit(me.Key())
			w.visit(me.Value())
		}
	case ast.StructKind:
		for _, field := range e.AsStruct().Fields() {
			w.visit(field.AsStructField().Value())
		}
	case ast.ComprehensionKind:
		c := e.AsComprehension()
		w.visit(c.IterRange())
		w.visit(c.AccuInit())
		w.visit(c.LoopCondition())
		w.visit(c.LoopStep())
		w.visit(c.Result())
	case ast.LiteralKind, ast.UnspecifiedExprKind:
		// Neither holds a reference.
	}
}

func (w *paramWalker) visitCall(call ast.CallExpr) {
	args := call.Args()
	switch call.FunctionName() {
	case operators.Index, operators.OptIndex, operators.OptSelect:
		// params["name"], params[?"name"] and params.?name.
		if len(args) == 2 && isParams(args[0]) {
			w.keyed(args[1], w.read)
			return
		}
	case operators.In:
		// "name" in params.
		if len(args) == 2 && isParams(args[1]) {
			w.keyed(args[0], w.tested)
			return
		}
	}
	if call.IsMemberFunction() {
		w.visit(call.Target())
	}
	for _, arg := range args {
		w.visit(arg)
	}
}

// keyed records the parameter a key expression names in set. A key that
// is not a string literal names no parameter that can be known here.
func (w *paramWalker) keyed(key ast.Expr, set map[string]struct{}) {
	if key.Kind() == ast.LiteralKind {
		if name, ok := key.AsLiteral().(types.String); ok {
			set[string(name)] = struct{}{}
			return
		}
	}
	w.dynamic = true
	w.visit(key)
}

func isParams(e ast.Expr) bool {
	return e != nil && e.Kind() == ast.IdentKind && e.AsIdent() == paramsVariable
}

func sortedKeys(set map[string]struct{}) []string {
	keys := make([]string, 0, len(set))
	for k := range set {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	return keys
}
