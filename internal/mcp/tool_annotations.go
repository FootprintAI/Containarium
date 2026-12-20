package mcp

// ToolAnnotations are the MCP behavior hints published for a tool. The wire
// contract is the MCPToolAnnotations message in mcp.proto.
//
// They are hints a client uses to decide what to offer or auto-approve, NOT a
// security control: enforcement stays with the token scopes the server checks.
//
// No omitempty on the hints: a client reads an absent destructiveHint or
// openWorldHint as true, so false has to be sent.
type ToolAnnotations struct {
	Title           string `json:"title,omitempty"`
	ReadOnlyHint    bool   `json:"readOnlyHint"`
	DestructiveHint bool   `json:"destructiveHint"`
	IdempotentHint  bool   `json:"idempotentHint"`
	OpenWorldHint   bool   `json:"openWorldHint"`
}

// The kinds of decision a tool can have. "Open" means it reaches something
// outside the platform (a git host, a registry, the internet, arbitrary code)
// or returns text written outside the platform's control.
var (
	// reads: changes nothing and returns nothing that should not be
	// auto-approved.
	reads     = ToolAnnotations{ReadOnlyHint: true, IdempotentHint: true}
	readsOpen = ToolAnnotations{ReadOnlyHint: true, IdempotentHint: true, OpenWorldHint: true}
	// adds: writes, but deletes and overwrites nothing the caller had.
	adds     = ToolAnnotations{}
	addsOpen = ToolAnnotations{OpenWorldHint: true}
	// destroys: may delete, overwrite, interrupt or run arbitrary code.
	destroys     = ToolAnnotations{DestructiveHint: true}
	destroysOpen = ToolAnnotations{DestructiveHint: true, OpenWorldHint: true}
	// gated: changes nothing, but is deliberately not offered as read-only
	// (secret material, or an admin-only surface).
	gated = ToolAnnotations{}
)

// annotationsFor returns the decision for a tool. A tool without one is
// advertised as the worst case rather than as the zero value, which would
// claim "additive write".
func annotationsFor(decisions map[string]ToolAnnotations, name string) ToolAnnotations {
	if a, ok := decisions[name]; ok {
		return a
	}
	return destroysOpen
}

// toolAnnotationAssignments is the decision per tool, the sibling of
// toolScopeAssignments(). It is deliberately not derived from the scope: read
// the handler (and, for a read, the RPC behind it) before adding an entry.
// TestEveryToolHasAnnotationDecision fails for a tool that has none.
//
// idempotentHint is claimed for reads only.
func toolAnnotationAssignments() map[string]ToolAnnotations {
	return map[string]ToolAnnotations{
		// container lifecycle
		"create_container":     addsOpen,
		"delete_container":     destroys,
		"start_container":      adds,
		"stop_container":       destroys,
		"resize_container":     destroys,
		"move_container":       destroys,
		"toggle_monitoring":    destroys,
		"toggle_auto_sleep":    destroys,
		"list_containers":      reads,
		"get_container":        reads,
		"code_hook":            reads,
		"code_hook_refresh":    destroysOpen, // downloads the release
		"debug_container":      readsOpen,    // returns sshd journal lines
		"get_metrics":          reads,
		"get_system_info":      reads,
		"check_for_updates":    readsOpen, // asks GitHub for the latest release
		"upgrade_backend":      destroysOpen,
		"get_upgrade_status":   reads,
		"list_backends":        reads,
		"get_backend":          reads,
		"set_metrics_export":   destroysOpen,
		"get_metrics_export":   reads,
		"backend_validate_gpu": adds, // deletes only the throwaway box it created
		"apply_box_skill_sets": destroys,
		"box_logs":             readsOpen,

		// secrets. get_secret returns the plaintext value into the model's
		// context, so a client must not auto-approve it.
		"set_secret":      destroys,
		"delete_secret":   destroys,
		"refresh_secrets": destroys,
		"get_secret":      gated,
		"list_secrets":    reads, // names and versions, no values

		// routes and network policy
		"list_routes":                 reads,
		"expose_port":                 destroysOpen, // upserts: can repoint a live hostname
		"delete_route":                destroys,
		"list_passthrough_routes":     reads,
		"add_passthrough_route":       destroysOpen, // upserts on (port, protocol)
		"delete_passthrough_route":    destroys,
		"network_guard_status":        reads,
		"network_tenant_capabilities": reads,
		"list_network_policies":       reads,
		"get_network_policy":          reads,
		"patch_tenant_access":         destroys,
		"set_waf_policy":              destroys,
		"delete_waf_policy":           destroys,
		"get_waf_policy":              reads,
		"list_waf_policies":           reads,
		"get_waf_status":              reads,
		"create_virtual_patch":        destroys, // replaces a patch for the same host and CVE
		"remove_virtual_patch":        destroys,
		"list_virtual_patches":        reads,
		"get_virtual_patch":           reads,

		// access
		"add_collaborator":        adds,
		"list_collaborators":      reads,
		"remove_collaborator":     destroys,
		"set_ssh_keys":            destroys,
		"terminate_user_sessions": destroys,
		"revoke_token":            destroys,
		"mint_gateway_token":      adds, // returns a new credential

		// recipes, agents, crews
		"list_recipes":       reads,
		"deploy_recipe":      destroysOpen, // may also upsert routes
		"list_agent_skills":  reads,
		"list_agent_engines": reads,
		"run_agent_skill":    destroysOpen,
		"call_agent":         destroysOpen,
		"list_crews":         reads,
		"run_crew":           destroysOpen,
		"crew_logs":          readsOpen,

		// coding runs and the developer loop
		"code_run": destroysOpen,
		// code_status and code_attach read a run over SSH, and when the server
		// cannot sign a certificate they first authorize a managed key on the box.
		"code_attach":        addsOpen,
		"code_status":        addsOpen,
		"code_stop":          destroys,
		"code_runs":          reads,
		"code_logs":          readsOpen,
		"code_pending":       readsOpen,
		"code_answer":        destroysOpen, // can approve a command the run is waiting on
		"code_egress_policy": reads,
		"push":               destroysOpen,
		"sync":               destroysOpen,
		"put_file":           destroys,
		"connect":            destroysOpen,
		"sync_ssh_config":    destroys, // rewrites a file on the caller's machine

		// runners
		"provision_runners": destroysOpen,
		"remove_runner":     destroysOpen,
		"list_runners":      readsOpen, // asks GitHub for registrations

		// compose autostart
		"compose_discover": reads,
		"compose_status":   reads,
		"compose_enable":   destroysOpen,
		"compose_disable":  destroys,

		// backups
		"create_backup":      destroysOpen, // can run a caller-supplied hook in the box
		"restore_backup":     destroys,
		"restore_box_backup": destroys,
		"verify_backup":      adds, // creates and drops its own scratch target
		"list_backups":       reads,

		// KMS (admin-only surface)
		"kms_status":              gated,
		"kms_envelope_coverage":   gated,
		"kms_migrate_to_envelope": destroys,

		// security
		"guardrail_policy_get":            reads,
		"security_process_policy_get":     reads,
		"security_process_policy_set":     destroys,
		"security_process_policy_release": destroys,
		"security_file_policy_get":        reads,
		"security_file_policy_set":        destroys,
		"security_workspace_watch_get":    reads,
		"security_workspace_watch_set":    destroys,
		"guardrail_dropin_trace":          destroys,
		"audit_trace":                     reads,
		"list_miner_signatures":           reads,
		"add_miner_signature":             adds,
		"remove_miner_signature":          destroys,
		"security_scan":                   addsOpen,
		"security_remediate":              destroys,
		"security_findings":               reads,
		"security_sentry_status":          reads,
		"list_bad_destinations":           reads,
		"add_bad_destination":             adds,
		"remove_bad_destination":          destroys,
		"list_security_sentry_findings":   reads,
		"query_flow_history":              reads,
		"resolve_security_sentry_finding": destroys,
		"install_zap":                     addsOpen,
		"zap_status":                      reads,
		"install_clamav":                  addsOpen,

		// tracker broker: content comes from, and goes to, an external host
		"tracker_get_issue":     readsOpen,
		"tracker_list_issues":   readsOpen,
		"tracker_get_change":    readsOpen,
		"sprint_board":          readsOpen,
		"sprint_list":           readsOpen,
		"tracker_comment":       addsOpen,
		"tracker_claim":         addsOpen,
		"tracker_create_issue":  addsOpen,
		"tracker_set_labels":    destroysOpen, // can remove labels
		"tracker_submit_change": destroysOpen, // pushes a branch
		"tracker_route_list":    gated,        // tracker:admin surface
	}
}
