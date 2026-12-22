# =============================================================================
# Containarium Terraform Module — Spot Instance + Persistent Disk
# =============================================================================

# -----------------------------------------------------------------------------
# Persistent disk for Incus data (survives spot termination)
# -----------------------------------------------------------------------------

resource "google_compute_disk" "incus_data" {
  count = var.use_persistent_disk ? 1 : 0

  name    = "${var.instance_name}-incus-data"
  type    = var.data_disk_type
  zone    = var.zone
  size    = var.data_disk_size
  project = var.project_id

  labels = merge(
    var.labels,
    {
      component = "containarium"
      role      = "storage"
      data_type = "incus-containers"
    }
  )

  dynamic "disk_encryption_key" {
    for_each = var.kms_key_self_link == "" ? [] : [1]
    content {
      kms_key_self_link = var.kms_key_self_link
    }
  }

  lifecycle {
    prevent_destroy = true
  }
}

# -----------------------------------------------------------------------------
# Snapshot schedule for daily backups
# -----------------------------------------------------------------------------

resource "google_compute_resource_policy" "incus_data_snapshot_policy" {
  count = var.enable_disk_snapshots ? 1 : 0

  name    = "${var.instance_name}-snapshot-policy"
  region  = var.region
  project = var.project_id

  snapshot_schedule_policy {
    schedule {
      daily_schedule {
        days_in_cycle = 1
        start_time    = "03:00"
      }
    }

    retention_policy {
      max_retention_days    = 30
      on_source_disk_delete = "KEEP_AUTO_SNAPSHOTS"
    }

    snapshot_properties {
      labels = {
        snapshot_type = "automated"
        resource      = "containarium"
      }
      storage_locations = [var.region]
      guest_flush       = true
    }
  }
}

# -----------------------------------------------------------------------------
# Spot VM Instance
# -----------------------------------------------------------------------------

locals {
  spot_vm_name = local.use_sentinel && var.spot_vm_name_suffix != "" ? "${var.instance_name}${var.spot_vm_name_suffix}" : var.instance_name

  # The incus bridge gateway. startup-spot.sh creates incusbr0 at a fixed
  # ipv4.address=10.0.3.1/24, so this is a module constant, not a guess.
  incus_bridge_gateway = "10.0.3.1/32"

  # Caddy runs INSIDE the containarium-core-caddy LXC, so PROXY v2 frames from
  # the sentinel cross the bridge and arrive with a source of 10.0.3.1 — never
  # the sentinel's own address. A trust list naming only the sentinel (or its
  # whole subnet) therefore matches nothing: Caddy treats every frame as
  # untrusted, discards it, and logs the bridge as the client.
  #
  # That failure is silent — no error, well-formed logs, just the wrong IP in
  # them — and it defeats anything keyed on client IP. Both of our production
  # primaries shipped this way; one logged 1037 of 1038 requests as 10.0.3.1
  # before it was noticed (#1668).
  #
  # So append the gateway rather than relying on operators to know about the
  # LXC hop. /32 not /24: trusting the whole bridge would let any container on
  # it assert an arbitrary client_ip via its own PROXY header, trading a
  # logging bug for a spoofing hole. distinct() keeps it idempotent when an
  # operator has already listed it.
  proxy_protocol_trusted_effective = var.enable_proxy_protocol ? distinct(concat(var.proxy_protocol_trusted_cidrs, [local.incus_bridge_gateway])) : var.proxy_protocol_trusted_cidrs
}

resource "google_compute_instance" "jump_server_spot" {
  count = var.use_spot_instance ? 1 : 0

  name         = local.spot_vm_name
  machine_type = var.machine_type
  zone         = var.zone
  project      = var.project_id

  tags = local.use_sentinel ? concat(var.instance_tags, ["containarium-spot-backend"]) : var.instance_tags

  # Spot instance configuration
  scheduling {
    preemptible                 = true
    automatic_restart           = false
    on_host_maintenance         = "TERMINATE"
    provisioning_model          = "SPOT"
    instance_termination_action = "STOP"
  }

  boot_disk {
    auto_delete       = var.boot_disk_auto_delete
    kms_key_self_link = var.kms_key_self_link == "" ? null : var.kms_key_self_link
    initialize_params {
      image = var.os_image
      size  = var.boot_disk_size
      type  = var.boot_disk_type
    }
  }

  # Attach persistent disk for Incus data
  dynamic "attached_disk" {
    for_each = var.use_persistent_disk ? [1] : []
    content {
      source      = google_compute_disk.incus_data[0].id
      device_name = "incus-data"
      mode        = "READ_WRITE"
    }
  }

  network_interface {
    network    = local.network
    subnetwork = local.subnetwork

    # Conditional external IP:
    # - sentinel mode: spot VM gets no external IP (or ephemeral if spot_vm_external_ip=true)
    # - non-sentinel mode: spot VM gets the static IP
    dynamic "access_config" {
      for_each = local.use_sentinel ? (var.spot_vm_external_ip ? [1] : []) : [1]
      content {
        nat_ip = local.use_sentinel ? null : google_compute_address.jump_server_ip.address
      }
    }
  }

  metadata = {
    ssh-keys = join("\n", [
      for user, key in var.admin_ssh_keys :
      "${user}:${key}"
    ])
    startup-script = templatefile("${path.module}/scripts/startup-spot.sh", {
      incus_version                = var.incus_version
      admin_users                  = keys(var.admin_ssh_keys)
      enable_monitoring            = var.enable_monitoring
      use_persistent_disk          = var.use_persistent_disk
      containarium_version         = var.containarium_version
      containarium_binary_url      = var.containarium_binary_url
      sentinel_binary_url          = local.use_sentinel ? "http://${google_compute_instance.sentinel[0].network_interface[0].network_ip}:8888/containarium" : ""
      jwt_secret                   = local.startup_jwt_secret
      sentinel_auth_secret         = local.startup_sentinel_auth_secret
      enable_peer_mtls             = var.enable_peer_mtls
      sentinel_ca_cert_pem         = trimspace(var.sentinel_ca_cert_pem)
      sentinel_internal_ip         = local.use_sentinel ? google_compute_instance.sentinel[0].network_interface[0].network_ip : ""
      fail2ban_whitelist_cidr      = var.fail2ban_whitelist_cidr
      enable_app_hosting           = var.enable_app_hosting
      base_domain                  = var.base_domain
      enable_proxy_protocol        = var.enable_proxy_protocol
      proxy_protocol_trusted_cidrs = local.proxy_protocol_trusted_effective
      ssh_host                     = var.ssh_host
      zfs_encryption_keyfile       = var.zfs_encryption_keyfile
      ssh_authz_keys_command       = var.ssh_authz_keys_command
      ssh_authz_keys_enforce       = var.ssh_authz_keys_enforce
    })
  }

  service_account {
    email  = var.service_account_email
    scopes = var.service_account_scopes
  }

  labels = merge(
    var.labels,
    {
      component     = "containarium"
      role          = "jump-server"
      instance_type = "spot"
    }
  )

  allow_stopping_for_update = true

  lifecycle {
    ignore_changes = [
      metadata["ssh-keys"],
    ]
  }
}
