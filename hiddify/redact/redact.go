// Package redact hides the values of an encrypted config (see hiddify/secret) in what a running core
// shows or stores: log lines, errors, URL test results. Whoever runs such a config sets them with Set;
// every way out of the core that may carry one passes its text through String.
//
// It hides what the config says, not what the network shows: a server's resolved IP is in the
// connections of the device for anyone to see.
package redact

import (
	"slices"
	"strings"
	"sync/atomic"
)

// Values are the texts to hide.
type Values struct {
	texts    []string
	replacer *strings.Replacer
}

var current atomic.Pointer[Values]

// New makes the values of texts; nil texts still mark the run as one whose config is hidden.
func New(texts []string) *Values {
	texts = slices.Clone(texts)
	// longest first, so a host is hidden before a part of it
	slices.SortStableFunc(texts, func(a, b string) int { return len(b) - len(a) })
	pairs := make([]string, 0, 2*len(texts))
	for _, text := range texts {
		if text != "" {
			pairs = append(pairs, text, "***")
		}
	}
	return &Values{texts: texts, replacer: strings.NewReplacer(pairs...)}
}

// Join hides the values of both; either may be nil.
func Join(a, b *Values) *Values {
	if a == nil {
		return b
	}
	if b == nil {
		return a
	}
	return New(append(slices.Clone(a.texts), b.texts...))
}

// Set makes values the ones hidden from now on; nil hides nothing.
func Set(values *Values) { current.Store(values) }

// Current is what Set was last given.
func Current() *Values { return current.Load() }

// Active reports whether the running config is hidden.
func Active() bool { return current.Load() != nil }

// String is text without the hidden values, for a message to the app. What is no UTF-8, as the answer of a broken server in
// an error can be, is replaced: protobuf refuses it, and the whole stream with the message ended.
func String(text string) string { return current.Load().String(strings.ToValidUTF8(text, "\uFFFD")) }

// String is text without these values; text itself when values is nil.
func (v *Values) String(text string) string {
	if v == nil {
		return text
	}
	return v.replacer.Replace(text)
}

// Error is err with its text redacted; what it wraps is still found by errors.Is and errors.As.
func Error(err error) error { return current.Load().Error(err) }

// Error is Error with these values.
func (v *Values) Error(err error) error {
	if err == nil || v == nil {
		return err
	}
	text := err.Error()
	if hidden := v.String(text); hidden != text {
		return &redactedError{hidden, err}
	}
	return err
}

type redactedError struct {
	text string
	err  error
}

func (e *redactedError) Error() string { return e.text }
func (e *redactedError) Unwrap() error { return e.err }
