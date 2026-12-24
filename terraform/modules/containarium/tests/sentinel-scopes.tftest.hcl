# Whole-module plan with a mocked google provider: pins which OAuth scopes the
# instances actually get, not just the local that computes them.
mock_provider "google" {}

variables {
  project_id             = "sentinel-scopes-test"
  enable_sentinel        = true
  use_spot_instance      = true
  service_account_scopes = ["logging-write", "monitoring-write"]
}

run "sentinel_instance_falls_back_to_shared_scopes" {
  command = plan
  assert {
    condition     = toset(google_compute_instance.sentinel[0].service_account[0].scopes) == toset(["logging-write", "monitoring-write"])
    error_message = "Without an override the sentinel instance must use service_account_scopes."
  }
}

run "sentinel_instance_uses_its_own_scopes" {
  command = plan
  variables {
    sentinel_service_account_scopes = ["compute-rw"]
  }
  assert {
    condition     = toset(google_compute_instance.sentinel[0].service_account[0].scopes) == toset(["compute-rw"])
    error_message = "The sentinel instance must use sentinel_service_account_scopes when set."
  }
  assert {
    condition     = toset(google_compute_instance.jump_server_spot[0].service_account[0].scopes) == toset(["logging-write", "monitoring-write"])
    error_message = "The sentinel override must not change the spot host's scopes."
  }
}
