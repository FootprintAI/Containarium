package cmd

import (
	"fmt"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/footprintai/containarium/internal/client"
	"github.com/footprintai/containarium/internal/credentials"
)

// runWhoamiVerify is `whoami --verify`: it prints what the daemon says about
// the credential, not what the local credentials file says (#4678).
func runWhoamiVerify(cmd *cobra.Command) error {
	server := whoamiServerFlag
	if server == "" {
		server = serverAddr // CONTAINARIUM_SERVER
	}
	// Without --token or CONTAINARIUM_TOKEN the token comes from the
	// credentials file. A file that can't be read is an error here: otherwise
	// it looks like "no token" and a host:port server is asked over gRPC,
	// answering for another credential.
	if server == "" || authToken == "" {
		path, err := credentials.DefaultPath()
		if err != nil {
			return err
		}
		cf, err := credentials.Load(path)
		if err != nil {
			return err
		}
		if server == "" {
			// The same fallback plain `whoami` uses, in both CLI builds.
			server = cf.DefaultServer
		}
	}
	server = canonicalServerAddr(server)
	if server == "" {
		return fmt.Errorf("%w (run `containarium login`, or pass --server)", errNoSession)
	}
	c, err := identityClient(server, resolveAuthToken(server))
	if err != nil {
		return err
	}
	defer func() { _ = c.Close() }()
	who, err := c.WhoAmI()
	if err != nil {
		return err
	}

	scopes := "unrestricted"
	if who.GetScopesRestricted() {
		scopes = orDash(strings.Join(who.GetScopes(), ", "))
	}
	expires := "-"
	if who.GetExpiresAt() != nil {
		expires = who.GetExpiresAt().AsTime().Format(time.RFC3339)
	}
	runBound := "no"
	if who.GetRunBound() {
		runBound = "yes"
	}
	out := cmd.OutOrStdout()
	fmt.Fprintf(out, "Server:      %s\n", server)
	fmt.Fprintf(out, "Username:    %s\n", who.GetUsername())
	fmt.Fprintf(out, "Roles:       %s\n", orDash(strings.Join(who.GetRoles(), ", ")))
	fmt.Fprintf(out, "Scopes:      %s\n", scopes)
	fmt.Fprintf(out, "Expires at:  %s\n", expires)
	fmt.Fprintf(out, "Run bound:   %s\n", runBound)
	return nil
}

// identityClient picks the transport. A bearer token is only read over REST;
// with no token, a host:port address is asked over gRPC, which answers for
// the client certificate.
func identityClient(server, token string) (client.IdentityAPI, error) {
	if token == "" && !httpMode && !strings.Contains(server, "://") {
		return client.NewGRPCClient(server, certsDir, insecure)
	}
	if token == "" {
		if path, err := credentials.DefaultPath(); err == nil {
			return nil, fmt.Errorf("%w for %s: no token in %s, --token or CONTAINARIUM_TOKEN", errNoSession, server, path)
		}
		return nil, errNoSession
	}
	return client.NewHTTPClient(server, token)
}
