package modelgateway

import (
	"net/http"
	"path"
	"strings"
)

// A boxed agent holds a gateway token, never the provider key. The gateway
// adds the real key to whatever it forwards, so everything a token may reach
// is whatever the key may reach: on a shared key that includes objects other
// tenants created (files, batches, stored responses, tuned models, caches).
// A built-in provider therefore forwards only the calls an agent needs to run
// a model: generate, count tokens, embed, and read the model list.
//
// The list is by method and path only. A forwarded model call can still name,
// in its body, an object stored on the same key by id. Listing is refused, so
// that needs an id the caller could not have learned through the gateway; it
// is what remains of sharing one key.
//
// A refused call is logged and counted as a path refusal, apart from the
// authentication denials: an agent CLI that makes background calls outside the
// list has not shown that its token is being probed.

// allowRule is one permitted method and path template. A template segment is
// literal text, "{}" for any one non-empty segment, or "{}:verb" for a segment
// that is any non-empty name followed by exactly ":verb" (Gemini's
// models/<model>:generateContent).
type allowRule struct {
	method   string
	template string
}

// allowList is a deny-by-default set of method and path rules.
type allowList []allowRule

// permits reports whether a request of this method for this upstream path may
// be forwarded. A path that is not already in clean form (dot segments, empty
// segments) is refused outright so a rule cannot be walked around with
// /v1/messages/../files.
func (l allowList) permits(method, upstreamPath string) bool {
	if path.Clean(upstreamPath) != upstreamPath {
		return false
	}
	got := strings.Split(upstreamPath, "/")
	for _, r := range l {
		if r.method == method && segmentsMatch(strings.Split(r.template, "/"), got) {
			return true
		}
	}
	return false
}

func segmentsMatch(template, got []string) bool {
	if len(template) != len(got) {
		return false
	}
	for i, t := range template {
		g := got[i]
		switch {
		case t == "{}":
			if g == "" || strings.ContainsAny(g, ":") {
				return false
			}
		case strings.HasPrefix(t, "{}:"):
			name, verb, ok := strings.Cut(g, ":")
			if !ok || name == "" || strings.Contains(verb, ":") || ":"+verb != t[len("{}"):] {
				return false
			}
		case t != g:
			return false
		}
	}
	return true
}

func anthropicAllowList() allowList {
	return allowList{
		{http.MethodPost, "/v1/messages"},
		{http.MethodPost, "/v1/messages/count_tokens"},
		{http.MethodGet, "/v1/models"},
		{http.MethodGet, "/v1/models/{}"},
	}
}

// openAIAllowList covers an OpenAI-shaped surface under prefix ("/v1" for
// OpenAI, "/v1beta/openai" for Gemini's compatible view).
func openAIAllowList(prefix string) allowList {
	return allowList{
		{http.MethodPost, prefix + "/chat/completions"},
		{http.MethodPost, prefix + "/completions"},
		{http.MethodPost, prefix + "/embeddings"},
		{http.MethodPost, prefix + "/responses"},
		{http.MethodGet, prefix + "/models"},
		{http.MethodGet, prefix + "/models/{}"},
	}
}

func geminiAllowList() allowList {
	var l allowList
	for _, v := range []string{"/v1", "/v1beta"} {
		l = append(l,
			allowRule{http.MethodGet, v + "/models"},
			allowRule{http.MethodGet, v + "/models/{}"},
		)
		for _, verb := range []string{"generateContent", "streamGenerateContent", "countTokens", "embedContent", "batchEmbedContents"} {
			l = append(l, allowRule{http.MethodPost, v + "/models/{}:" + verb})
		}
	}
	return l
}
