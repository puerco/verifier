// SPDX-FileCopyrightText: Copyright 2026 The SLSA Authors
// SPDX-License-Identifier: Apache-2.0

package controls

import (
	"errors"
	"fmt"
	"slices"

	"github.com/slsa-framework/verifier/pkg/slsa/eval"
)

// validateParams holds every check's expression to the params the check
// declares, so the declarations can be trusted to say what a control
// takes: which params a caller may set, and which a run still needs.
// The expression is read from its syntax tree (eval.ParamReferences).
//
// For each check:
//   - the expression must parse;
//   - it must name the params it uses: a computed key, or params used
//     whole, leaves them unknown;
//   - every param it uses must be declared in parameters,
//     optionalParameters or refiningParameters;
//   - every declared param must be used;
//   - a refining param must be asked about ('name' in params or
//     has(params.name)): reading it unguarded would fail the run
//     whenever the caller leaves it out, which is what a refining param
//     promises not to do.
func validateParams(c *Control) error {
	var errs []error
	for i := range c.Checks {
		if err := validateCheckParams(&c.Checks[i]); err != nil {
			errs = append(errs, fmt.Errorf("control %q check #%d: %w", c.ID, i, err))
		}
	}
	return errors.Join(errs...)
}

func validateCheckParams(ck *Check) error {
	refs, err := eval.ParamReferences(ck.Expression)
	if err != nil {
		return err
	}

	var errs []error
	if refs.Dynamic {
		errs = append(errs, errors.New(
			"expression uses params in a way that names no param: "+
				`read each one by name (params.name or params["name"])`))
	}

	declared := slices.Concat(ck.Parameters, ck.OptionalParameters, ck.RefiningParameters)
	used := refs.Names()
	for _, name := range used {
		if !slices.Contains(declared, name) {
			errs = append(errs, fmt.Errorf(
				"expression uses param %q, which the check does not declare: "+
					"list it in parameters, optionalParameters or refiningParameters", name))
		}
	}
	for _, name := range declared {
		if !slices.Contains(used, name) {
			errs = append(errs, fmt.Errorf("param %q is declared but the expression never uses it", name))
		}
	}
	for _, name := range ck.RefiningParameters {
		if slices.Contains(used, name) && !slices.Contains(refs.Tested, name) {
			errs = append(errs, fmt.Errorf(
				"refining param %q is read without asking whether it is set: "+
					"guard it with '%s' in params", name, name))
		}
	}
	return errors.Join(errs...)
}
