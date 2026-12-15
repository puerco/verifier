// SPDX-FileCopyrightText: Copyright 2026 The SLSA Authors
// SPDX-License-Identifier: Apache-2.0

package controls

import "slices"

// ParamNames returns, sorted and without duplicates, every param name
// controls of track declare. A control is included only when its track
// is the one asked for. Names come from the declarations only
// (parameters, optionalParameters and refiningParameters). Load time
// checks that an expression reads exactly the params it declares, so
// the declarations are the full list.
func (c *Catalog) ParamNames(track Track) []string {
	if c == nil {
		return nil
	}
	return ParamNamesOf(track, flatten(c.Controls))
}

// ParamNamesOf returns, sorted and without duplicates, the param names
// declared by controls on track. Nil controls are skipped. User controls
// loaded with --controls are not part of a Catalog; pass them here.
func ParamNamesOf(track Track, ctrls []*Control) []string {
	seen := map[string]struct{}{}
	for _, ctrl := range ctrls {
		if ctrl == nil || Track(ctrl.Track) != track {
			continue
		}
		for _, name := range ctrl.ParamNames() {
			seen[name] = struct{}{}
		}
	}
	if len(seen) == 0 {
		return nil
	}
	names := make([]string, 0, len(seen))
	for name := range seen {
		names = append(names, name)
	}
	slices.Sort(names)
	return names
}

// ParamNames returns the param names the control's checks declare, in
// no particular order and possibly with duplicates.
func (c *Control) ParamNames() []string {
	if c == nil {
		return nil
	}
	var names []string
	for i := range c.Checks {
		names = append(names, c.Checks[i].ParamNames()...)
	}
	return names
}

// ParamNames returns the param names the check declares, in declaration
// order and possibly with duplicates.
func (c *Check) ParamNames() []string {
	if c == nil {
		return nil
	}
	names := make([]string, 0, len(c.Parameters)+len(c.OptionalParameters)+len(c.RefiningParameters))
	names = append(names, c.Parameters...)
	names = append(names, c.OptionalParameters...)
	names = append(names, c.RefiningParameters...)
	return names
}
