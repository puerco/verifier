// SPDX-FileCopyrightText: Copyright 2026 The SLSA Authors
// SPDX-License-Identifier: Apache-2.0

package slsa

import (
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/policylabs/attestation"

	"github.com/slsa-framework/verifier/pkg/slsa/controls"
	"github.com/slsa-framework/verifier/pkg/slsa/eval"
)

// ErrUnreadParams is returned by Verify when the caller set parameters
// that nothing in the run read: the expectation they state was never
// compared with the attestation, so a verdict would pass for one that
// was. The name may be a valid one whose control has no check for the
// statement's predicate type or buildType.
var ErrUnreadParams = errors.New("parameters were set that no control read")

// UnreadParamsError carries the detail behind ErrUnreadParams: the
// parameters, sorted, and the kind of attestation they had no effect on.
type UnreadParamsError struct {
	Params        []string
	PredicateType string
	BuildType     string // empty for predicates without one
}

func (e *UnreadParamsError) Error() string {
	about := "predicate type " + e.PredicateType
	if e.BuildType != "" {
		about += ", buildType " + e.BuildType
	}
	return fmt.Sprintf("no control that applies to the attestation (%s) read these parameters, so they were not checked: %s",
		about, strings.Join(e.Params, ", "))
}

func (e *UnreadParamsError) Unwrap() error { return ErrUnreadParams }

// checkParamsRead returns an UnreadParamsError when opts sets a
// parameter that no control in ran read from the statement. readElsewhere
// names the parameters the verifier itself read, outside any control.
func checkParamsRead(
	opts *VerificationOptions, stmt attestation.Statement, readElsewhere []string, ran ...[]*controls.Control,
) error {
	if len(opts.Params) == 0 {
		return nil
	}
	predicate, err := extractPredicate(stmt)
	if err != nil {
		return err
	}
	predicateType := string(stmt.GetPredicateType())
	buildType := eval.BuildTypeOf(predicate)

	read := slices.Clone(readElsewhere)
	for _, c := range slices.Concat(ran...) {
		ck := applicableCheck(c, predicateType, buildType)
		if ck == nil || missesOptionalParam(ck, opts.Params) {
			continue
		}
		read = append(read, ck.ParamNames()...)
	}

	var unread []string
	for name := range opts.Params {
		if !slices.Contains(read, name) {
			unread = append(unread, name)
		}
	}
	if len(unread) == 0 {
		return nil
	}
	slices.Sort(unread)
	return &UnreadParamsError{Params: unread, PredicateType: predicateType, BuildType: buildType}
}

// missesOptionalParam reports whether an optional parameter of the check
// is not set. Such a check is skipped without evaluating its expression,
// so it reads none of its parameters, not even the ones that are set.
func missesOptionalParam(ck *controls.Check, params map[string]any) bool {
	return slices.ContainsFunc(ck.OptionalParameters, func(name string) bool {
		_, ok := params[name]
		return !ok
	})
}
