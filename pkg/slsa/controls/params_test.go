// SPDX-FileCopyrightText: Copyright 2026 The SLSA Authors
// SPDX-License-Identifier: Apache-2.0

package controls

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestCheckParamNames(t *testing.T) {
	t.Parallel()

	c := &Check{
		Expression:         `params.a == x && ('b' in params) && params["c"] != "" && params['d'] != "" && "e" in params`,
		Parameters:         []string{"declared"},
		OptionalParameters: []string{"optional"},
	}
	assert.ElementsMatch(t,
		[]string{"declared", "optional", "a", "b", "c", "d", "e"},
		c.ParamNames(),
	)
}

func TestCatalogParamNames(t *testing.T) {
	t.Parallel()

	cat := &Catalog{Controls: map[Category][]*Control{
		BuildType: {
			{ID: "one", Checks: []Check{{Expression: "params.zeta == 1", Parameters: []string{"alpha"}}}},
			{ID: "two", Checks: []Check{{Expression: "true", OptionalParameters: []string{"alpha", "beta"}}}},
		},
		SourceCore: {nil},
	}}
	assert.Equal(t, []string{"alpha", "beta", "zeta"}, cat.ParamNames())

	var nilCat *Catalog
	assert.Empty(t, nilCat.ParamNames())
}

// The embedded catalog must expose the params the CLI documents and
// sets from its own flags, including enforced_since, which the source
// controls only read inside their expressions.
func TestEmbeddedCatalogParamNames(t *testing.T) {
	t.Parallel()

	cat, err := LoadEmbedded()
	require.NoError(t, err)
	names := cat.ParamNames()
	for _, want := range []string{
		"enforced_since",
		"expected_branch",
		"expected_source",
		"expected_source_repo",
		"expected_tag",
		"trusted_builders",
	} {
		assert.Contains(t, names, want)
	}
}
