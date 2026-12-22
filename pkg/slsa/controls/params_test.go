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

	// The expression mentions names and a method call. Neither is a
	// declared param, so neither is returned: declarations are the list.
	c := &Check{
		Expression:         `params.size() > 0 && params.a == x && ('b' in params) && params["c"] != ""`,
		Parameters:         []string{"declared"},
		OptionalParameters: []string{"optional"},
		RefiningParameters: []string{"refining"},
	}
	assert.Equal(t,
		[]string{"declared", "optional", "refining"},
		c.ParamNames(),
	)

	var nilCheck *Check
	assert.Nil(t, nilCheck.ParamNames())
}

func TestCatalogParamNames(t *testing.T) {
	t.Parallel()

	cat := &Catalog{Controls: map[Category][]*Control{
		BuildType: {
			{ID: "one", Track: "build", Checks: []Check{{
				Parameters:         []string{"alpha"},
				RefiningParameters: []string{"zeta"},
			}}},
			{ID: "two", Track: "build", Checks: []Check{{
				OptionalParameters: []string{"alpha", "beta"},
			}}},
			// A source control filed under a build category still
			// belongs to its own track.
			{ID: "other", Track: "source", Checks: []Check{{
				Parameters: []string{"gamma"},
			}}},
		},
		SourceCore: {nil},
	}}
	assert.Equal(t, []string{"alpha", "beta", "zeta"}, cat.ParamNames(TrackBuild))
	assert.Equal(t, []string{"gamma"}, cat.ParamNames(TrackSource))
	assert.Nil(t, cat.ParamNames("sideways"))

	var nilCat *Catalog
	assert.Nil(t, nilCat.ParamNames(TrackBuild))
}

func TestParamNamesOfUserControls(t *testing.T) {
	t.Parallel()

	user := []*Control{
		{ID: "team", Track: "build", Checks: []Check{{Parameters: []string{"team"}}}},
		{ID: "note", Track: "source", Checks: []Check{{RefiningParameters: []string{"note"}}}},
		nil,
	}
	assert.Equal(t, []string{"team"}, ParamNamesOf(TrackBuild, user))
	assert.Equal(t, []string{"note"}, ParamNamesOf(TrackSource, user))
	assert.Nil(t, ParamNamesOf(TrackBuild, nil))
}

// The embedded catalog's params are per track. enforced_since is a
// refining param on the source track. expected_builder is declared by
// the example-test-builder buildType control, so it belongs to build.
func TestEmbeddedCatalogParamNames(t *testing.T) {
	t.Parallel()

	cat, err := LoadEmbedded()
	require.NoError(t, err)

	assert.Equal(t, []string{
		"expected_branch",
		"expected_builder",
		"expected_source",
		"expected_substitutions",
		"expected_tag",
		"expected_versioned_tag",
		"expected_workflow_inputs",
		"trusted_builders",
	}, cat.ParamNames(TrackBuild))

	assert.Equal(t, []string{
		"enforced_since",
		"expected_branch",
		"expected_source_repo",
		"expected_tag",
	}, cat.ParamNames(TrackSource))
}
