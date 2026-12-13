// SPDX-FileCopyrightText: Copyright 2026 The SLSA Authors
// SPDX-License-Identifier: Apache-2.0

package controls

import (
	"regexp"
	"slices"
)

// paramRefPattern matches the ways a CEL expression reads a param:
// params.name, params["name"] / params['name'] and 'name' in params.
var paramRefPattern = regexp.MustCompile(
	`params\.([A-Za-z_][A-Za-z0-9_]*)` +
		`|params\[\s*["']([A-Za-z_][A-Za-z0-9_]*)["']\s*\]` +
		`|["']([A-Za-z_][A-Za-z0-9_]*)["']\s+in\s+params\b`,
)

// ParamNames returns, sorted and without duplicates, every param name
// a control in the catalog can consume: the names its checks declare in
// parameters and optionalParameters, plus any name an expression reads
// without declaring it (for example an optional filter guarded by
// "'name' in params").
func (c *Catalog) ParamNames() []string {
	if c == nil {
		return nil
	}
	seen := map[string]struct{}{}
	for _, ctrls := range c.Controls {
		for _, ctrl := range ctrls {
			if ctrl == nil {
				continue
			}
			for i := range ctrl.Checks {
				for _, name := range ctrl.Checks[i].ParamNames() {
					seen[name] = struct{}{}
				}
			}
		}
	}
	names := make([]string, 0, len(seen))
	for name := range seen {
		names = append(names, name)
	}
	slices.Sort(names)
	return names
}

// ParamNames returns the param names the check declares or reads in its
// expression, in no particular order and possibly with duplicates.
func (c *Check) ParamNames() []string {
	names := make([]string, 0, len(c.Parameters)+len(c.OptionalParameters))
	names = append(names, c.Parameters...)
	names = append(names, c.OptionalParameters...)
	for _, m := range paramRefPattern.FindAllStringSubmatch(c.Expression, -1) {
		for _, g := range m[1:] {
			if g != "" {
				names = append(names, g)
			}
		}
	}
	return names
}
