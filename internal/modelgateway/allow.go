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
// A built-in provider therefore forwards only model calls that keep no stored
// state: generate, count tokens, embed, moderate, read the model list, and the
// stateless image and speech calls.
//
// The list is by method and path only, and it narrows what a token reaches; it
// does not make a shared key private. What remains reachable:
//
//   - A forwarded call can name, in its body, an object stored on the same key
//     (OpenAI's previous_response_id, a file id in a message). The gateway does
//     not read those fields.
//   - OpenAI stores a POST /v1/responses result by default, so a later call
//     with that response id from any token on the key can continue from it.
//   - GET models is forwarded because clients need it, and on OpenAI it lists
//     the organisation's fine-tuned models. Their ids are valid as the model
//     of a forwarded call, so on a shared key one tenant can learn and use a
//     model another tenant tuned.
//
// The list applies to every token for a built-in provider, including one whose
// key_owner claim spends its owner's own key: that owner's boxes still share
// the key with one another.
//
// A refused call is logged and counted as a path refusal, apart from the
// authentication denials: an agent CLI that makes background calls outside the
// list has not shown that its token is being probed.

// Template segments. Anything else in a template is literal text.
const (
	// segModelID is one model-id segment: letters, digits, '.', '_' and '-'.
	segModelID = "{}"
	// segModelIDColon is a model-id segment that may also carry ':' (OpenAI's
	// fine-tuned ids, ft:<base>:<org>::<id>).
	segModelIDColon = "{:}"
	// segModelVerbPrefix starts a "{}:verb" segment: a model id without ':'
	// followed by exactly ":verb" (Gemini's models/<model>:generateContent).
	segModelVerbPrefix = "{}:"
)

// allowRule is one permitted method and path template.
type allowRule struct {
	method   string
	template string
}

// allowList is a deny-by-default set of method and path rules.
type allowList []allowRule

// permits reports whether a request of this method for this (decoded)
// upstream path may be forwarded. Refused outright, whatever the rules:
//
//   - a path not already in clean form (dot segments, empty segments, a
//     trailing slash), so a rule cannot be walked around with
//     /v1/messages/../files or its encoded forms;
//   - a path that still carries '%' or '\' after decoding: a double-encoded
//     form (%252e%252e%252f) or a backslash separator that an upstream front
//     end might decode or fold a second time.
func (l allowList) permits(method, upstreamPath string) bool {
	if path.Clean(upstreamPath) != upstreamPath || strings.ContainsAny(upstreamPath, "%\\") {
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
		case t == segModelID:
			if !isModelID(g, false) {
				return false
			}
		case t == segModelIDColon:
			if !isModelID(g, true) {
				return false
			}
		case strings.HasPrefix(t, segModelVerbPrefix):
			name, verb, ok := strings.Cut(g, ":")
			if !ok || !isModelID(name, false) || ":"+verb != t[len(segModelID):] {
				return false
			}
		case t != g:
			return false
		}
	}
	return true
}

// isModelID reports whether s is a non-empty model id: ASCII letters, digits,
// '.', '_' and '-', plus ':' when colon is set. A segment of dots only is a
// dot segment, which permits has already refused through the clean-form check.
func isModelID(s string, colon bool) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c >= '0' && c <= '9',
			c == '.', c == '_', c == '-':
		case c == ':' && colon:
		default:
			return false
		}
	}
	return true
}

func anthropicAllowList() allowList {
	return allowList{
		{http.MethodPost, "/v1/messages"},
		{http.MethodPost, "/v1/messages/count_tokens"},
		// Anthropic's OpenAI SDK compatibility layer: stateless generation.
		{http.MethodPost, "/v1/chat/completions"},
		{http.MethodGet, "/v1/models"},
		{http.MethodGet, "/v1/models/" + segModelIDColon},
	}
}

// openAICompatibleAllowList covers an OpenAI-shaped surface under prefix
// ("/v1" for OpenAI, "/v1beta/openai" for Gemini's compatible view): the
// generation calls both serve, the model list, and the extra stateless POST
// paths the caller names.
func openAICompatibleAllowList(prefix string, extraPosts ...string) allowList {
	l := allowList{
		{http.MethodGet, prefix + "/models"},
		{http.MethodGet, prefix + "/models/" + segModelIDColon},
	}
	posts := append([]string{"/chat/completions", "/completions", "/embeddings", "/responses"}, extraPosts...)
	for _, p := range posts {
		l = append(l, allowRule{http.MethodPost, prefix + p})
	}
	return l
}

// registeredAllowList is the list for a provider registered from the
// environment when config.EnvGatewayRestrictRegistered is on: the shared
// OpenAI-compatible calls under /v1, plus the chat and model list calls without
// it, which a client whose base URL is the bare provider makes (the LibreChat
// recipe). Other calls without /v1 are left out: a model server can answer them
// in its own format, which carries no usage the gateway can meter.
func registeredAllowList() allowList {
	return append(openAICompatibleAllowList("/v1"),
		allowRule{http.MethodGet, "/models"},
		allowRule{http.MethodGet, "/models/" + segModelIDColon},
		allowRule{http.MethodPost, "/chat/completions"},
	)
}

// openAIAllowList is OpenAI's list. Beyond generation and the model list:
//
//   - /responses/compact and /responses/input_tokens are generation helpers of
//     the responses API (compact a context, count its tokens). They take the
//     same body as POST /responses, previous_response_id included, so they
//     reach no stored state that POST /responses does not.
//   - /moderations, /images/generations, /audio/speech and
//     /audio/transcriptions are model calls that return a result and store
//     nothing on the key.
//
// GET /responses (the Responses WebSocket upgrade) is not listed: a socket
// carries the same response.create payloads, previous_response_id and stored
// responses included, in frames the gateway's metering and inbound scan do not
// read. See the known gap in cmd/model-gateway/README.md.
func openAIAllowList() allowList {
	return openAICompatibleAllowList("/v1",
		"/responses/compact",
		"/responses/input_tokens",
		"/moderations",
		"/images/generations",
		"/audio/speech",
		"/audio/transcriptions",
	)
}

// geminiOpenAIAllowList is Gemini's OpenAI-compatible view: the shared set
// plus stateless image generation.
func geminiOpenAIAllowList() allowList {
	return openAICompatibleAllowList("/v1beta/openai", "/images/generations")
}

// geminiAllowList is the native Gemini API under /v1 and /v1beta. /v1alpha is
// not listed. :predict is a stateless generation call (Imagen);
// :predictLongRunning is not listed, since its result is a stored operation.
func geminiAllowList() allowList {
	var l allowList
	for _, v := range []string{"/v1", "/v1beta"} {
		l = append(l,
			allowRule{http.MethodGet, v + "/models"},
			allowRule{http.MethodGet, v + "/models/" + segModelID},
		)
		for _, verb := range []string{"generateContent", "streamGenerateContent", "countTokens", "embedContent", "batchEmbedContents", "predict"} {
			l = append(l, allowRule{http.MethodPost, v + "/models/" + segModelVerbPrefix + verb})
		}
	}
	return l
}
