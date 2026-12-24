//go:build !containarium_client

package cmd

import (
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"runtime"
	"testing"

	"github.com/spf13/cobra"

	"github.com/footprintai/containarium/internal/hostharden"
)

// recordMetadataBlock replaces the firewall call and returns the bridges it
// was asked to block.
func recordMetadataBlock(t *testing.T) *[]string {
	t.Helper()
	var bridges []string
	old := metadataBlock
	metadataBlock = func(_ *cobra.Command, bridge string) { bridges = append(bridges, bridge) }
	t.Cleanup(func() { metadataBlock = old })
	return &bridges
}

func setLoginFlags(t *testing.T, tokenFile string) {
	t.Helper()
	oldCP, oldID, oldTok := cloudControlPlane, cloudHostID, cloudTokenFile
	cloudControlPlane, cloudHostID, cloudTokenFile = "cp.example.com:443", "host-1", tokenFile
	t.Cleanup(func() { cloudControlPlane, cloudHostID, cloudTokenFile = oldCP, oldID, oldTok })
}

// `cloud login` lets the cloud place other organizations' containers on this
// host, so it applies the metadata-endpoint block like `cloud enroll`.
func TestCloudLogin_AppliesMetadataBlock(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	if runtime.GOOS == "windows" {
		// os.UserHomeDir, which cloud.DefaultPath uses, reads USERPROFILE there.
		t.Setenv("USERPROFILE", home)
	}
	tokenFile := filepath.Join(t.TempDir(), "token")
	if err := os.WriteFile(tokenFile, []byte("secret-token\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	setLoginFlags(t, tokenFile)
	bridges := recordMetadataBlock(t)

	if err := runCloudLogin(&cobra.Command{}, nil); err != nil {
		t.Fatalf("runCloudLogin: %v", err)
	}
	if len(*bridges) != 1 || (*bridges)[0] != hostharden.DefaultBridge {
		t.Fatalf("metadata block calls = %v, want exactly one for %q", *bridges, hostharden.DefaultBridge)
	}
	if _, err := os.Stat(filepath.Join(home, ".containarium", "cloud.yaml")); err != nil {
		t.Errorf("the enrollment was not saved: %v", err)
	}
}

// A login that fails enrolls nothing, so it changes no firewall rule.
func TestCloudLogin_FailedLoginAppliesNoBlock(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	tokenFile := filepath.Join(t.TempDir(), "token")
	if err := os.WriteFile(tokenFile, []byte("  \n"), 0o600); err != nil {
		t.Fatal(err)
	}
	setLoginFlags(t, tokenFile)
	bridges := recordMetadataBlock(t)

	if err := runCloudLogin(&cobra.Command{}, nil); err == nil {
		t.Fatal("an empty token file was accepted")
	}
	if len(*bridges) != 0 {
		t.Errorf("the metadata block ran for a failed login: %v", *bridges)
	}
}

// Every command that makes this host run other people's containers applies the
// block. `service install` and `pool join` need root and systemd, so this
// checks the code of all four rather than running them.
func TestEnrollingCommandsApplyMetadataBlock(t *testing.T) {
	for file, funcs := range map[string][]string{
		"cloud.go":     {"runCloudEnroll", "runCloudLogin"},
		"pool_join.go": {"runPoolJoin"},
		"service.go":   {"runServiceInstall"},
	} {
		parsed, err := parser.ParseFile(token.NewFileSet(), file, nil, 0)
		if err != nil {
			t.Fatalf("parse %s: %v", file, err)
		}
		for _, name := range funcs {
			if !funcCalls(parsed, name, "metadataBlock") {
				t.Errorf("%s in %s does not call metadataBlock", name, file)
			}
		}
	}
}

// funcCalls reports whether the function named fn calls callee directly.
func funcCalls(f *ast.File, fn, callee string) bool {
	for _, d := range f.Decls {
		decl, ok := d.(*ast.FuncDecl)
		if !ok || decl.Name.Name != fn || decl.Body == nil {
			continue
		}
		found := false
		ast.Inspect(decl.Body, func(n ast.Node) bool {
			if call, ok := n.(*ast.CallExpr); ok {
				if id, ok := call.Fun.(*ast.Ident); ok && id.Name == callee {
					found = true
				}
			}
			return !found
		})
		return found
	}
	return false
}
