package client

import (
	"io"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/encoding/protojson"

	pb "github.com/footprintai/containarium/pkg/pb/containarium/v1"
)

// #3969: RedactBoxText over REST. The box goes in the path and the text in
// the body; both answers decode into the typed response; an error status is
// an error and no response.
func TestHTTPRedactBoxText(t *testing.T) {
	var gotMethod, gotPath, gotAuth string
	var gotBody pb.RedactBoxTextRequest
	reply := `{"redacted":{"text":"write to [EMAIL#1]","redacted":[{"kind":"GUARDRAIL_KIND_PII","type":"EMAIL","count":"1"}],"engineId":"mock-engine","engineVersion":"v7"}}`
	code := http.StatusOK
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotMethod, gotPath, gotAuth = r.Method, r.URL.EscapedPath(), r.Header.Get("Authorization")
		b, _ := io.ReadAll(r.Body)
		gotBody.Reset()
		_ = protojson.Unmarshal(b, &gotBody)
		w.WriteHeader(code)
		_, _ = io.WriteString(w, reply)
	}))
	defer srv.Close()
	c, err := NewHTTPClient(srv.URL, "tok")
	require.NoError(t, err)

	req := &pb.RedactBoxTextRequest{Username: "al/ice", Text: "write to ann@example.com",
		BlockKinds: []pb.GuardrailKind{pb.GuardrailKind_GUARDRAIL_KIND_SECRET}}
	resp, err := c.RedactBoxText(req)
	require.NoError(t, err)
	require.Equal(t, http.MethodPost, gotMethod)
	require.Equal(t, "/v1/containers/al%2Fice/guardrail-redact", gotPath)
	require.Equal(t, "Bearer tok", gotAuth)
	require.Equal(t, "write to ann@example.com", gotBody.GetText())
	require.Equal(t, []pb.GuardrailKind{pb.GuardrailKind_GUARDRAIL_KIND_SECRET}, gotBody.GetBlockKinds())
	red := resp.GetRedacted()
	require.Equal(t, "write to [EMAIL#1]", red.GetText())
	require.Equal(t, "mock-engine", red.GetEngineId())
	require.Equal(t, "v7", red.GetEngineVersion())
	require.Len(t, red.GetRedacted(), 1)
	require.Equal(t, pb.GuardrailKind_GUARDRAIL_KIND_PII, red.GetRedacted()[0].GetKind())
	require.EqualValues(t, 1, red.GetRedacted()[0].GetCount())

	reply = `{"refused":{"blocked":[{"kind":"GUARDRAIL_KIND_SECRET","type":"AWS_ACCESS_KEY_ID","count":"2"}]}}`
	resp, err = c.RedactBoxText(req)
	require.NoError(t, err)
	require.Nil(t, resp.GetRedacted())
	require.Len(t, resp.GetRefused().GetBlocked(), 1)
	require.Equal(t, "AWS_ACCESS_KEY_ID", resp.GetRefused().GetBlocked()[0].GetType())

	// Fail closed: an error status is an error, whatever the body holds.
	code, reply = http.StatusServiceUnavailable, `{"code":14,"message":"guardrail redact: the box's engine could not be reached or could not redact the text; no text returned"}`
	resp, err = c.RedactBoxText(req)
	require.ErrorContains(t, err, "no text returned")
	require.Nil(t, resp)
}
