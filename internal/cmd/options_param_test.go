// SPDX-FileCopyrightText: Copyright 2026 The SLSA Authors
// SPDX-License-Identifier: Apache-2.0

package cmd

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/slsa-framework/verifier/pkg/slsa/controls"
)

// acceptedParams is the list a checkParamNames error prints after
// "accepted params: ".
func acceptedParams(t *testing.T, err error) string {
	t.Helper()
	_, list, ok := strings.Cut(err.Error(), "accepted params: ")
	require.True(t, ok, "error has no accepted list: %v", err)
	return list
}

func TestParseParamString(t *testing.T) {
	t.Parallel()

	name, val, err := parseParam("foo:bar")
	require.NoError(t, err)
	assert.Equal(t, "foo", name)
	assert.Equal(t, "bar", val)
}

func TestParseParamStringWithComma(t *testing.T) {
	t.Parallel()

	// A bare string value with a comma is preserved as-is — not a list,
	// because the value isn't bracketed.
	name, val, err := parseParam("name:Juan Perez, Esquire")
	require.NoError(t, err)
	assert.Equal(t, "name", name)
	assert.Equal(t, "Juan Perez, Esquire", val)
}

func TestParseParamList(t *testing.T) {
	t.Parallel()

	name, val, err := parseParam("names:[Juan Perez, John Peters]")
	require.NoError(t, err)
	assert.Equal(t, "names", name)
	assert.Equal(t, []string{"Juan Perez", "John Peters"}, val)
}

func TestParseParamListWithQuotedCommas(t *testing.T) {
	t.Parallel()

	name, val, err := parseParam(`names:["Juan Perez, Esquire", John Peters]`)
	require.NoError(t, err)
	assert.Equal(t, "names", name)
	assert.Equal(t, []string{"Juan Perez, Esquire", "John Peters"}, val)
}

func TestParseParamColonInValue(t *testing.T) {
	t.Parallel()

	// URL-style values with colons must split on the first one only.
	name, val, err := parseParam("source:git+https://example.com/repo")
	require.NoError(t, err)
	assert.Equal(t, "source", name)
	assert.Equal(t, "git+https://example.com/repo", val)
}

func TestParseParamEmptyValue(t *testing.T) {
	t.Parallel()

	name, val, err := parseParam("foo:")
	require.NoError(t, err)
	assert.Equal(t, "foo", name)
	assert.Empty(t, val)
}

func TestParseParamErrors(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name  string
		input string
	}{
		{"missing colon", "foo"},
		{"empty name", ":bar"},
		{"only whitespace name", "   :bar"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			_, _, err := parseParam(tc.input)
			assert.Error(t, err)
		})
	}
}

func TestParseParamsMultiple(t *testing.T) {
	t.Parallel()

	parsed, err := parseParams([]string{
		"foo:bar",
		"names:[a, b, c]",
		"source:git+https://example.com/repo",
	})
	require.NoError(t, err)
	assert.Equal(t, "bar", parsed["foo"])
	assert.Equal(t, []string{"a", "b", "c"}, parsed["names"])
	assert.Equal(t, "git+https://example.com/repo", parsed["source"])
}

func TestParseParamsErrorPropagates(t *testing.T) {
	t.Parallel()

	_, err := parseParams([]string{"foo:bar", "broken-no-colon"})
	require.Error(t, err)
}

func TestParamOptionsValidate(t *testing.T) {
	t.Parallel()

	po := &paramOptions{Raw: []string{"foo:bar", "names:[x, y]"}}
	require.NoError(t, po.Validate())
	assert.Equal(t, "bar", po.Params["foo"])
	assert.Equal(t, []string{"x", "y"}, po.Params["names"])
}

func TestCheckParamNames(t *testing.T) {
	t.Parallel()

	cat, err := controls.LoadEmbedded()
	require.NoError(t, err)

	t.Run("known names pass on their own track", func(t *testing.T) {
		t.Parallel()
		require.NoError(t, checkParamNames(map[string]any{
			"expected_source":  "git+https://example.com/repo",
			"expected_branch":  "main",
			"expected_builder": "https://example.com/builder",
			"trusted_builders": []string{"https://example.com/builder"},
		}, controls.TrackBuild, cat, nil))
		require.NoError(t, checkParamNames(map[string]any{
			"expected_branch":      "main",
			"expected_source_repo": "git+https://example.com/repo",
			"enforced_since":       "2025-01-01T00:00:00Z",
		}, controls.TrackSource, cat, nil))
	})

	t.Run("a name from the other track is rejected", func(t *testing.T) {
		t.Parallel()
		err := checkParamNames(map[string]any{
			"enforced_since": "2025-01-01T00:00:00Z",
		}, controls.TrackBuild, cat, nil)
		require.ErrorIs(t, err, ErrUnknownParams)
		assert.Contains(t, err.Error(), `"enforced_since"`)
		assert.NotContains(t, acceptedParams(t, err), "enforced_since")
		assert.Contains(t, acceptedParams(t, err), "trusted_builders")

		err = checkParamNames(map[string]any{
			"expected_builder": "https://example.com/builder",
			"trusted_builders": []string{"https://example.com/builder"},
		}, controls.TrackSource, cat, nil)
		require.ErrorIs(t, err, ErrUnknownParams)
		assert.Contains(t, err.Error(), `"expected_builder"`)
		assert.Contains(t, err.Error(), `"trusted_builders"`)
		list := acceptedParams(t, err)
		assert.Contains(t, list, "enforced_since")
		assert.NotContains(t, list, "expected_builder")
		assert.NotContains(t, list, "trusted_builders")
	})

	t.Run("no params pass", func(t *testing.T) {
		t.Parallel()
		require.NoError(t, checkParamNames(nil, controls.TrackBuild, cat, nil))
		require.NoError(t, checkParamNames(nil, controls.TrackBuild, nil, nil))
	})

	t.Run("a typo is rejected with a suggestion", func(t *testing.T) {
		t.Parallel()
		err := checkParamNames(map[string]any{
			"expected_source":  "git+https://example.com/repo",
			"expected_branchh": "main",
		}, controls.TrackBuild, cat, nil)
		require.ErrorIs(t, err, ErrUnknownParams)
		assert.Contains(t, err.Error(), `"expected_branchh" (did you mean "expected_branch"?)`)
		assert.Contains(t, err.Error(), "accepted params:")
		assert.NotContains(t, err.Error(), `"expected_source"`)
		// The suggestion list is the build track, not the source track.
		list := acceptedParams(t, err)
		assert.NotContains(t, list, "enforced_since")
		assert.NotContains(t, list, "expected_source_repo")
		assert.Contains(t, list, "expected_branch")
	})

	t.Run("an unrelated name gets no suggestion", func(t *testing.T) {
		t.Parallel()
		err := checkParamNames(map[string]any{"colour": "blue", "zz": "x"}, controls.TrackBuild, cat, nil)
		require.ErrorIs(t, err, ErrUnknownParams)
		assert.Contains(t, err.Error(), `"colour", "zz"; accepted params:`)
		assert.NotContains(t, err.Error(), "did you mean")
	})

	t.Run("a user control's param is accepted on its track", func(t *testing.T) {
		t.Parallel()
		user := []*controls.Control{
			{Track: "build", Checks: []controls.Check{{Parameters: []string{"team"}}}},
			{Track: "source", Checks: []controls.Check{{Parameters: []string{"note"}}}},
		}
		require.NoError(t, checkParamNames(map[string]any{
			"team": "security",
		}, controls.TrackBuild, cat, user))
		require.NoError(t, checkParamNames(map[string]any{
			"note": "hello",
		}, controls.TrackSource, cat, user))

		// The other track's user control does not make the name known.
		err := checkParamNames(map[string]any{"note": "hello"}, controls.TrackBuild, cat, user)
		require.ErrorIs(t, err, ErrUnknownParams)
		assert.Contains(t, err.Error(), `"note"`)
		list := acceptedParams(t, err)
		assert.Contains(t, list, "team")
		assert.NotContains(t, list, "note")

		err = checkParamNames(map[string]any{"team": "security"}, controls.TrackSource, cat, user)
		require.ErrorIs(t, err, ErrUnknownParams)
		assert.Contains(t, err.Error(), `"team"`)
		list = acceptedParams(t, err)
		assert.Contains(t, list, "note")
		assert.NotContains(t, list, "team")
	})
}

func TestEditDistance(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		a, b string
		want int
	}{
		{"", "", 0},
		{"abc", "", 3},
		{"expected_branch", "expected_branch", 0},
		{"expected_branchh", "expected_branch", 1},
		{"expected_brnach", "expected_branch", 2},
		{"kitten", "sitting", 3},
	} {
		assert.Equal(t, tc.want, editDistance(tc.a, tc.b), "%q vs %q", tc.a, tc.b)
	}
}
