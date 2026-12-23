package cmd

import (
	"bytes"
	"testing"

	pb "github.com/footprintai/containarium/pkg/pb/containarium/v1"
)

func TestPrintRecipeDeployWarnings(t *testing.T) {
	var b bytes.Buffer
	printRecipeDeployWarnings(&b, nil)
	if b.Len() != 0 {
		t.Errorf("no warnings printed %q", b.String())
	}
	printRecipeDeployWarnings(&b, []*pb.RecipeDeployWarning{{
		Code:    pb.RecipeDeployWarningCode_RECIPE_DEPLOY_WARNING_CODE_MODEL_GATEWAY_UNRESOLVED,
		Message: "gateway not set up",
	}})
	const want = "WARNING: gateway not set up (RECIPE_DEPLOY_WARNING_CODE_MODEL_GATEWAY_UNRESOLVED)\n"
	if b.String() != want {
		t.Errorf("got %q, want %q", b.String(), want)
	}
}
