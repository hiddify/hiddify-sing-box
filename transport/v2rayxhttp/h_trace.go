package xhttp

import (
	"context"
	"net/http/httptrace"
)

// hWithoutTrace is ctx without the httptrace.ClientTrace in it. Deadline, cancellation and every
// other value stay.
//
// A trace is about one HTTP request, but Go's HTTP clients dial with the request's context, and
// httptrace.WithClientTrace also calls the hooks that are in the context already. Dialling can make
// other HTTP requests: the ECH config is asked from a DNS server behind an XHTTP proxy, or the
// detour is one. Their connections were then reported to the request that waited for the dial. It
// took itself for connected, or crashed the core where the report had no connection (hGotConn).
func hWithoutTrace(ctx context.Context) context.Context {
	if httptrace.ContextClientTrace(ctx) == nil {
		return ctx
	}
	return hUntraced{ctx}
}

type hUntraced struct{ context.Context }

// Value knows the trace by its type: httptrace does not export its key.
func (c hUntraced) Value(key any) any {
	value := c.Context.Value(key)
	if _, isTrace := value.(*httptrace.ClientTrace); isTrace {
		return nil
	}
	return value
}
