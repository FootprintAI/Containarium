# The secret values handed to the startup-script templates are gated by
# secrets_in_startup_script (default false), so by default nothing sensitive
# is written into instance metadata. Evaluated without cloud providers by
# scripts/test-startup-secrets.sh.
variables {
  project_id            = "startup-secrets-test"
  jwt_secret            = "test-secret-do-not-use-jwt"
  sentinel_auth_secret  = "test-secret-do-not-use-auth"
  sentinel_admin_secret = "test-secret-do-not-use-admin"
}

run "default_embeds_no_secret" {
  command = plan
  assert {
    condition     = local.startup_jwt_secret == "" && local.startup_sentinel_auth_secret == "" && local.startup_sentinel_admin_secret == ""
    error_message = "By default no secret value may be passed to a startup-script template."
  }
}

run "opt_in_embeds_secrets" {
  command = plan
  variables { secrets_in_startup_script = true }
  assert {
    condition     = local.startup_jwt_secret == "test-secret-do-not-use-jwt" && local.startup_sentinel_auth_secret == "test-secret-do-not-use-auth" && local.startup_sentinel_admin_secret == "test-secret-do-not-use-admin"
    error_message = "With secrets_in_startup_script = true the three values must be passed through unchanged."
  }
}

run "sentinel_service_account_falls_back" {
  command = plan
  variables { service_account_email = "shared@example.test" }
  assert {
    condition     = local.sentinel_service_account_email == "shared@example.test"
    error_message = "Without an override the sentinel uses service_account_email."
  }
}

run "sentinel_service_account_override" {
  command = plan
  variables {
    service_account_email          = "shared@example.test"
    sentinel_service_account_email = "sentinel@example.test"
  }
  assert {
    condition     = local.sentinel_service_account_email == "sentinel@example.test"
    error_message = "sentinel_service_account_email must override service_account_email for the sentinel."
  }
}

run "sentinel_service_account_scopes_fall_back" {
  command = plan
  variables { service_account_scopes = ["logging-write", "monitoring-write"] }
  assert {
    condition     = local.sentinel_service_account_scopes == tolist(["logging-write", "monitoring-write"])
    error_message = "Without an override the sentinel uses service_account_scopes."
  }
}

run "sentinel_service_account_scopes_override" {
  command = plan
  variables {
    service_account_scopes          = ["cloud-platform"]
    sentinel_service_account_scopes = ["logging-write"]
  }
  assert {
    condition     = local.sentinel_service_account_scopes == tolist(["logging-write"])
    error_message = "sentinel_service_account_scopes must override service_account_scopes for the sentinel."
  }
}
