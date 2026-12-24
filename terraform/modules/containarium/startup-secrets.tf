# Values handed to the startup-script templates.
#
# Startup scripts are stored in instance metadata. By default the module does
# NOT put the JWT / sentinel secrets there (see secrets_in_startup_script in
# variables.tf); the scripts then keep whatever secret files already exist on
# the host. Evaluated by scripts/test-startup-secrets.sh.
locals {
  startup_jwt_secret              = var.secrets_in_startup_script ? var.jwt_secret : ""
  startup_sentinel_auth_secret    = var.secrets_in_startup_script ? var.sentinel_auth_secret : ""
  startup_sentinel_admin_secret   = var.secrets_in_startup_script ? var.sentinel_admin_secret : ""
  sentinel_service_account_email  = var.sentinel_service_account_email != null ? var.sentinel_service_account_email : var.service_account_email
  sentinel_service_account_scopes = var.sentinel_service_account_scopes != null ? var.sentinel_service_account_scopes : var.service_account_scopes
}
