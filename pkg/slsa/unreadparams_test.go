// SPDX-FileCopyrightText: Copyright 2026 The SLSA Authors
// SPDX-License-Identifier: Apache-2.0

package slsa

import (
	"context"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/slsa-framework/verifier/pkg/slsa/controls"
)

func TestCheckParamsRead(t *testing.T) {
	t.Parallel()

	const (
		predicateType = "https://slsa.dev/provenance/v1"
		buildType     = "https://example.com/buildType@v1" // of the fixture
	)
	stmt := loadTestStatement(t, "v1-build.intoto.json")
	ctrl := func(ck controls.Check) *controls.Control {
		return &controls.Control{ID: "c", Checks: []controls.Check{ck}}
	}
	applies := ctrl(controls.Check{
		PredicateType: predicateType, BuildTypes: []string{buildType},
		Parameters: []string{"must"}, OptionalParameters: []string{"may"}, RefiningParameters: []string{"extra"},
	})
	otherBuildType := ctrl(controls.Check{
		PredicateType: predicateType, BuildTypes: []string{"https://example.com/other"}, OptionalParameters: []string{"tag"},
	})
	otherPredicate := ctrl(controls.Check{
		PredicateType: "https://slsa.dev/provenance/v0.2", Parameters: []string{"tag"},
	})
	pair := ctrl(controls.Check{PredicateType: predicateType, OptionalParameters: []string{"a", "b"}})

	for _, tc := range []struct {
		name      string
		params    []string
		elsewhere []string
		ran       []*controls.Control
		unread    []string
	}{
		{name: "no params", ran: []*controls.Control{applies}},
		{name: "every kind of declaration reads", params: []string{"must", "may", "extra"}, ran: []*controls.Control{applies}},
		{name: "a missing refining param gates nothing", params: []string{"must", "may"}, ran: []*controls.Control{applies}},
		{name: "control for another buildType", params: []string{"tag"}, ran: []*controls.Control{otherBuildType}, unread: []string{"tag"}},
		{name: "control for another predicate type", params: []string{"tag"}, ran: []*controls.Control{otherPredicate}, unread: []string{"tag"}},
		{name: "no controls ran", params: []string{"tag"}, unread: []string{"tag"}},
		{name: "read outside the controls", params: []string{"tag"}, elsewhere: []string{"tag"}},
		{name: "all unread params, sorted", params: []string{"z", "must", "may", "a"}, ran: []*controls.Control{applies}, unread: []string{"a", "z"}},
		{name: "check with both optional params", params: []string{"a", "b"}, ran: []*controls.Control{pair}},
		{name: "check skipped for its other optional param", params: []string{"a"}, ran: []*controls.Control{pair}, unread: []string{"a"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			params := map[string]any{}
			for _, p := range tc.params {
				params[p] = "x"
			}
			err := checkParamsRead(&VerificationOptions{Params: params}, stmt, tc.elsewhere, tc.ran)
			if tc.unread == nil {
				require.NoError(t, err)
				return
			}
			require.ErrorIs(t, err, ErrUnreadParams)
			var unread *UnreadParamsError
			require.ErrorAs(t, err, &unread)
			assert.Equal(t, tc.unread, unread.Params)
			assert.Equal(t, predicateType, unread.PredicateType)
			assert.Equal(t, buildType, unread.BuildType)
		})
	}
}

// Verify refuses valid params of the embedded catalog when the control
// that reads them has no check for the statement.
func TestVerifyRefusesUnreadParams(t *testing.T) {
	t.Parallel()

	v, err := New()
	require.NoError(t, err)
	build := map[string]any{"expected_source": "unused", "trusted_builders": []string{"unused"}}

	for _, tc := range []struct {
		name, fixture string
		base          map[string]any
		param         string
		track         controls.Track
		want          bool // the param is refused
	}{
		{"tag, buildType without checks", "v1-build.intoto.json", build, "expected_tag", controls.TrackBuild, true},
		{"tag, attester", "attester-watcher-v1-tag.intoto.json", build, "expected_tag", controls.TrackBuild, false},
		{"tag, source provenance", "source.intoto.json", nil, "expected_tag", controls.TrackSource, true},
		{"tag, tag provenance", "tag.intoto.json", nil, "expected_tag", controls.TrackSource, false},
		{"enforcement date, source provenance", "source.intoto.json", nil, "enforced_since", controls.TrackSource, false},
		{"enforcement date, tag provenance", "tag.intoto.json", nil, "enforced_since", controls.TrackSource, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			opts := []VerificationOption{WithTrack(tc.track), WithParam(tc.param, "2026-01-01T00:00:00Z")}
			for k, val := range tc.base {
				opts = append(opts, WithParam(k, val))
			}
			_, err := v.Verify(context.Background(), loadTestStatement(t, tc.fixture), opts...)
			if !tc.want {
				require.NoError(t, err)
				return
			}
			var unread *UnreadParamsError
			require.ErrorAs(t, err, &unread)
			assert.Equal(t, []string{tc.param}, unread.Params)
		})
	}

	// The attester's ref is checked, its inputs are not: one param read
	// does not excuse another.
	_, err = v.Verify(context.Background(), loadTestStatement(t, "attester-watcher-v1-tag.intoto.json"),
		WithParam("expected_source", "unused"), WithParam("trusted_builders", []string{"unused"}),
		WithParam("expected_tag", "v0.1.0-rc.3"), WithParam("expected_workflow_inputs", []string{"a=b"}))
	require.ErrorIs(t, err, ErrUnreadParams)
	require.ErrorContains(t, err, "expected_workflow_inputs")
	require.ErrorContains(t, err, "https://slsa.dev/buildtypes/watcher/v1")
	require.NotContains(t, err.Error(), "expected_tag")
}
