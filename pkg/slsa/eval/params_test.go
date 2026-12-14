// SPDX-FileCopyrightText: Copyright 2026 The SLSA Authors
// SPDX-License-Identifier: Apache-2.0

package eval

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestParamReferences(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		name       string
		expression string
		read       []string
		tested     []string
		dynamic    bool
	}{
		{
			name:       "no params",
			expression: `predicate.repoUri == "https://example.com/repo"`,
		},
		{
			name:       "field selection",
			expression: `predicate.tag == params.expected_tag`,
			read:       []string{"expected_tag"},
		},
		{
			name:       "index by string literal",
			expression: `params["a"] == 1 && params['b'] == 2`,
			read:       []string{"a", "b"},
		},
		{
			name:       "optional selection and optional index",
			expression: `params.?a.orValue("") == "" && params[?"b"].orValue("") == ""`,
			read:       []string{"a", "b"},
		},
		{
			name:       "membership test",
			expression: `!('enforced_since' in params) || c.since <= timestamp(string(params.enforced_since))`,
			read:       []string{"enforced_since"},
			tested:     []string{"enforced_since"},
		},
		{
			name:       "has macro",
			expression: `has(params.a) && params.a == 1`,
			read:       []string{"a"},
			tested:     []string{"a"},
		},
		{
			name:       "only tested",
			expression: `"a" in params || has(params.b)`,
			tested:     []string{"a", "b"},
		},
		{
			name:       "inside macros, calls, lists and maps",
			expression: `predicate.xs.exists(x, x == string(params.a)) && params.b.all(kv, kv in [params.c]) && {"k": params.d}.size() == 1`,
			read:       []string{"a", "b", "c", "d"},
		},
		{
			name:       "a method on params is not a parameter",
			expression: `params.size() > 0`,
			dynamic:    true,
		},
		{
			name:       "a method on a parameter is a read of it",
			expression: `params.trusted_builders.exists(b, b == "x")`,
			read:       []string{"trusted_builders"},
		},
		{
			name:       "computed index",
			expression: `params[predicate.name] == 1`,
			dynamic:    true,
		},
		{
			name:       "computed membership test",
			expression: `predicate.name in params`,
			dynamic:    true,
		},
		{
			name:       "a computed key built from a parameter",
			expression: `params[params.a] == 1`,
			read:       []string{"a"},
			dynamic:    true,
		},
		{
			name:       "params passed whole",
			expression: `size(params) == 0 || params == {}`,
			dynamic:    true,
		},
		{
			name:       "a string that mentions params is not a reference",
			expression: `predicate.note == "params.fake and 'x' in params"`,
		},
		{
			name:       "a field called params on something else",
			expression: `predicate.params.a == 1`,
		},
		{
			name:       "names are reported once, sorted",
			expression: `params.b == params.a && params.b == params["a"]`,
			read:       []string{"a", "b"},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			refs, err := ParamReferences(tc.expression)
			require.NoError(t, err)
			assert.ElementsMatch(t, tc.read, refs.Read, "read")
			assert.ElementsMatch(t, tc.tested, refs.Tested, "tested")
			assert.Equal(t, tc.dynamic, refs.Dynamic, "dynamic")
		})
	}
}

func TestParamReferencesSyntaxError(t *testing.T) {
	t.Parallel()
	_, err := ParamReferences(`params.a ==`)
	require.ErrorContains(t, err, "parsing expression")
}

func TestParamRefsNames(t *testing.T) {
	t.Parallel()
	refs := &ParamRefs{Read: []string{"b", "c"}, Tested: []string{"a", "b"}}
	assert.Equal(t, []string{"a", "b", "c"}, refs.Names())
}
