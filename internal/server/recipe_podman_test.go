package server

import (
	"strings"
	"testing"

	"github.com/footprintai/containarium/internal/auth"
	"github.com/footprintai/containarium/pkg/core/recipes"
	pb "github.com/footprintai/containarium/pkg/pb/containarium/v1"
)

// #4597: a recipe deploy asks for Podman only when the recipe declares
// requires_podman, and the deploy output says so.

const podmanRecipeYAML = `recipes:
  - id: plain
    image: x
    post_start:
      - echo up
  - id: needs-podman
    image: x
    requires_podman: true
    post_start:
      - echo up
`

func TestDeployRecipe_PodmanFollowsRecipeDeclaration(t *testing.T) {
	for _, tc := range []struct {
		name, recipe string
		async, want  bool
	}{
		{name: "undeclared", recipe: "plain"},
		{name: "undeclared async", recipe: "plain", async: true},
		{name: "declared", recipe: "needs-podman", want: true},
		{name: "declared async", recipe: "needs-podman", async: true, want: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			catalog := recipes.New()
			if err := catalog.LoadFromBytes([]byte(podmanRecipeYAML)); err != nil {
				t.Fatal(err)
			}
			boxes := &createRecordingBoxes{fakeRecipeBoxes: &fakeRecipeBoxes{}}
			if tc.async {
				boxes.postStartRan = make(chan struct{})
			}
			srv := &RecipeServer{catalog: catalog, boxes: boxes}

			resp, err := srv.DeployRecipe(tenantWithScopes("alice", auth.ScopeContainersWrite),
				&pb.DeployRecipeRequest{RecipeId: tc.recipe, Name: "alice", Async: tc.async})
			if err != nil {
				t.Fatalf("deploy: %v", err)
			}
			if tc.async {
				<-boxes.postStartRan
			}
			got := boxes.createRequests()
			if len(got) != 1 {
				t.Fatalf("inner CreateContainer called %d times, want 1", len(got))
			}
			if got[0].GetEnablePodman() != tc.want {
				t.Errorf("enable_podman = %v, want %v", got[0].GetEnablePodman(), tc.want)
			}
			if said := strings.Contains(resp.GetMessage(), "Podman"); said != tc.want {
				t.Errorf("message mentions Podman = %v, want %v: %q", said, tc.want, resp.GetMessage())
			}
		})
	}
}
