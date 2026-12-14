// SPDX-FileCopyrightText: Copyright 2026 The SLSA Authors
// SPDX-License-Identifier: Apache-2.0

package controls

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestValidateParams(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		name     string
		check    Check
		wantErrs []string
	}{
		{
			name:  "no params",
			check: Check{Expression: `predicate.name == "x"`},
		},
		{
			name: "every kind declared and used",
			check: Check{
				Expression:         `params.must == params.may && (!('extra' in params) || params.extra == 1)`,
				Parameters:         []string{"must"},
				OptionalParameters: []string{"may"},
				RefiningParameters: []string{"extra"},
			},
		},
		{
			name: "refining param guarded with has",
			check: Check{
				Expression:         `!has(params.extra) || params.extra == 1`,
				RefiningParameters: []string{"extra"},
			},
		},
		{
			name: "refining param that is only asked about",
			check: Check{
				Expression:         `'extra' in params`,
				RefiningParameters: []string{"extra"},
			},
		},
		{
			name: "a method on a declared param",
			check: Check{
				Expression: `params.trusted_builders.exists(b, b == "x")`,
				Parameters: []string{"trusted_builders"},
			},
		},
		{
			name:     "undeclared param read",
			check:    Check{Expression: `params.expected_tag == "v1"`},
			wantErrs: []string{`expression uses param "expected_tag", which the check does not declare`},
		},
		{
			name:     "undeclared param behind a guard",
			check:    Check{Expression: `!('since' in params) || params.since == "x"`},
			wantErrs: []string{`expression uses param "since", which the check does not declare`},
		},
		{
			name: "one declared, one not",
			check: Check{
				Expression: `params.a == params.b`,
				Parameters: []string{"a"},
			},
			wantErrs: []string{`expression uses param "b"`},
		},
		{
			name: "declared but never used",
			check: Check{
				Expression:         `params.a == 1`,
				Parameters:         []string{"a"},
				OptionalParameters: []string{"stale"},
			},
			wantErrs: []string{`param "stale" is declared but the expression never uses it`},
		},
		{
			name: "a param only mentioned in a string is not used",
			check: Check{
				Expression: `predicate.note == "params.a"`,
				Parameters: []string{"a"},
			},
			wantErrs: []string{`param "a" is declared but the expression never uses it`},
		},
		{
			name: "refining param read without a guard",
			check: Check{
				Expression:         `params.extra == 1`,
				RefiningParameters: []string{"extra"},
			},
			wantErrs: []string{`refining param "extra" is read without asking whether it is set`},
		},
		{
			name: "computed key",
			check: Check{
				Expression: `params[predicate.name] == params.a`,
				Parameters: []string{"a"},
			},
			wantErrs: []string{"names no param"},
		},
		{
			name:     "params used whole",
			check:    Check{Expression: `params.size() == 0`},
			wantErrs: []string{"names no param"},
		},
		{
			name:     "every problem is reported",
			check:    Check{Expression: `params.a == 1 && size(params) > 0`, Parameters: []string{"b"}},
			wantErrs: []string{"names no param", `expression uses param "a"`, `param "b" is declared but`},
		},
		{
			name:     "expression that does not parse",
			check:    Check{Expression: `params.a ==`, Parameters: []string{"a"}},
			wantErrs: []string{"parsing expression"},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			tc.check.PredicateType = "https://slsa.dev/provenance/v1"
			ctrl := &Control{ID: "c", Title: "C", Track: "build", Checks: []Check{tc.check}}
			err := validateParams(ctrl)
			if len(tc.wantErrs) == 0 {
				require.NoError(t, err)
				return
			}
			require.Error(t, err)
			require.ErrorContains(t, err, `control "c" check #0`)
			for _, want := range tc.wantErrs {
				require.ErrorContains(t, err, want)
			}
		})
	}
}

// Both ways into the package hold controls to their declarations: the
// user-control loaders here, and the embedded catalog through
// LoadEmbedded, which the other tests load.
func TestParseRejectsUndeclaredParam(t *testing.T) {
	t.Parallel()

	const control = `track: build
id: user-check
title: User Check
checks:
  - predicateType: https://slsa.dev/provenance/v1
    expression: predicate.runDetails.metadata.invocationId.startsWith(string(params.my_prefix))
`
	_, err := Parse([]byte(control))
	require.ErrorContains(t, err, `control "user-check" check #0`)
	require.ErrorContains(t, err, `expression uses param "my_prefix", which the check does not declare`)

	ctrls, err := Parse([]byte(control + "    parameters:\n      - my_prefix\n"))
	require.NoError(t, err)
	require.Len(t, ctrls, 1)

	path := filepath.Join(t.TempDir(), "ctrl.yaml")
	require.NoError(t, os.WriteFile(path, []byte(control), 0o600))
	_, err = Load(path)
	require.ErrorContains(t, err, `expression uses param "my_prefix"`)
}
