# fmt.Errorf `%s` classification (#3787 slice 1)

Every `fmt.Errorf` call under `internal/server` and `internal/gateway` (non-test files) whose format string contains a `%s`, classed by what the interpolated value is. Source for the quoting slices and the regression check on #3787.

Classes:

- **tenant-controlled**: a tenant, API caller or box can set the value (box or user name, skill or crew id, image reference, text produced inside a box, a peer response body that can echo one). A control character in it reaches the log raw. To be quoted with `%q`; multi-line operator diagnostics stay readable.
- **operator-set**: set by the operator through configuration, environment variables, cluster spec or the operator's own peers and services. Not changed.
- **internal**: a constant, enum, number, or text the daemon generates. Not changed.

A site is classed by its riskiest argument. Where a site already quotes the tenant value with `%q` and only a constant uses `%s`, it is classed by the `%s` value (the reason says so). Line numbers are from the commit the table was generated on.

| # | Site | Class | Reason |
|---|------|-------|--------|
| 1 | `internal/server/a2a_client.go:101` | tenant-controlled | response body of a tenant-run agent endpoint |
| 2 | `internal/server/a2a_client.go:104` | tenant-controlled | response body of a tenant-run agent endpoint |
| 3 | `internal/server/agent_run_usage.go:54` | tenant-controlled | error text reported by the in-box agent run |
| 4 | `internal/server/agent_server.go:1548` | tenant-controlled | skill id and box name from the request, plus box stderr |
| 5 | `internal/server/agent_server.go:1608` | tenant-controlled | box name and the tail of the box's own serve log |
| 6 | `internal/server/agent_server.go:1610` | tenant-controlled | skill id, box name and the tail of the box's serve log |
| 7 | `internal/server/agent_server.go:1764` | tenant-controlled | box name and exit reason produced inside the box |
| 8 | `internal/server/agent_server.go:1775` | tenant-controlled | box name and in-box agent error text |
| 9 | `internal/server/agent_task_store.go:171` | internal | task id is a daemon-minted UUID |
| 10 | `internal/server/agent_task_store.go:188` | internal | task id is a daemon-minted UUID |
| 11 | `internal/server/agent_task_store.go:200` | internal | task id is a daemon-minted UUID |
| 12 | `internal/server/agent_task_store.go:203` | internal | task id is a daemon-minted UUID |
| 13 | `internal/server/agent_task_store.go:224` | internal | task id is a daemon-minted UUID |
| 14 | `internal/server/anonbox_funnel.go:57` | internal | funnel kind comes from a compiled-in constant list |
| 15 | `internal/server/autoupdate.go:193` | internal | truncated hex checksums computed by the daemon |
| 16 | `internal/server/autoupdate.go:212` | internal | stdout of the daemon's own downloaded binary, multi-line operator diagnostic |
| 17 | `internal/server/autoupdate.go:399` | internal | duration from daemon constants |
| 18 | `internal/server/backup_server.go:162` | operator-set | environment variable name and its operator-set value |
| 19 | `internal/server/backup_server.go:181` | operator-set | environment variable name |
| 20 | `internal/server/backup_server.go:184` | operator-set | environment variable name and operator-set backend value |
| 21 | `internal/server/backup_server.go:189` | operator-set | environment variable name |
| 22 | `internal/server/box_run_checkout_sweep.go:234` | tenant-controlled | user is a box account name |
| 23 | `internal/server/box_run_checkout_sweep.go:266` | tenant-controlled | user is a box account name |
| 24 | `internal/server/box_run_command_policy.go:328` | internal | compile-time constant path |
| 25 | `internal/server/box_run_command_policy.go:332` | internal | compile-time constant path |
| 26 | `internal/server/box_run_log.go:470` | tenant-controlled | stderr of a command run inside the box (multi-line diagnostic, keep readable) |
| 27 | `internal/server/box_run_skill_sets.go:299` | internal | constant manifest file name; parse error from daemon code |
| 28 | `internal/server/box_run_skill_sets.go:302` | internal | constant manifest file name |
| 29 | `internal/server/box_run_skill_sets.go:307` | internal | the %s is a constant manifest file name; the set id is already %q |
| 30 | `internal/server/box_run_start.go:88` | tenant-controlled | stderr of a command run inside the box (multi-line diagnostic, keep readable) |
| 31 | `internal/server/box_run_start.go:439` | tenant-controlled | output of a command run inside the box |
| 32 | `internal/server/box_run_token_install.go:67` | tenant-controlled | stderr of a command run inside the box |
| 33 | `internal/server/box_run_token_install.go:79` | tenant-controlled | stderr of a command run inside the box |
| 34 | `internal/server/box_run_token_install.go:146` | internal | constant timeout |
| 35 | `internal/server/box_run_user.go:107` | internal | %s is the constant unprivileged run-user name |
| 36 | `internal/server/box_run_user.go:112` | internal | %s is the constant unprivileged run-user name |
| 37 | `internal/server/box_run_user.go:248` | internal | engine name from a compiled-in constant |
| 38 | `internal/server/bridge_dns.go:53` | operator-set | network bridge name from daemon configuration |
| 39 | `internal/server/bridge_dns.go:60` | operator-set | network bridge name from daemon configuration |
| 40 | `internal/server/cloud_container_actuator.go:72` | tenant-controlled | box local name derived from the tenant username |
| 41 | `internal/server/cloud_container_actuator.go:74` | tenant-controlled | box local name derived from the tenant username |
| 42 | `internal/server/cloud_container_actuator.go:82` | tenant-controlled | box local name derived from the tenant username |
| 43 | `internal/server/cloud_container_actuator.go:114` | tenant-controlled | box local name derived from the tenant username |
| 44 | `internal/server/cloud_container_actuator.go:126` | tenant-controlled | box local name derived from the tenant username |
| 45 | `internal/server/cloud_container_actuator.go:134` | tenant-controlled | box local name derived from the tenant username |
| 46 | `internal/server/cloud_container_actuator.go:140` | tenant-controlled | box local name derived from the tenant username |
| 47 | `internal/server/cluster_caps.go:139` | operator-set | size string from the operator's cluster spec (node group name is already %q) |
| 48 | `internal/server/cluster_caps.go:144` | operator-set | size string from the operator's cluster spec |
| 49 | `internal/server/cluster_caps.go:149` | operator-set | size string from the operator's cluster spec |
| 50 | `internal/server/cluster_isolation.go:50` | operator-set | environment variable name |
| 51 | `internal/server/cluster_isolation.go:101` | operator-set | environment variable name and its parse error |
| 52 | `internal/server/cluster_isolation.go:105` | operator-set | environment variable name |
| 53 | `internal/server/cluster_reconciler.go:122` | operator-set | environment key name |
| 54 | `internal/server/cluster_reconciler.go:125` | operator-set | environment key name |
| 55 | `internal/server/cluster_reconciler.go:396` | operator-set | worker node name from the operator's cluster spec |
| 56 | `internal/server/cluster_reconciler.go:410` | operator-set | worker node name from the operator's cluster spec |
| 57 | `internal/server/cluster_reconciler.go:415` | operator-set | worker node name from the operator's cluster spec |
| 58 | `internal/server/collaborator_store_recovery.go:220` | operator-set | fixed home-root path from daemon configuration |
| 59 | `internal/server/container_server.go:1049` | tenant-controlled | username from the create request |
| 60 | `internal/server/container_server.go:1075` | tenant-controlled | username from the create request |
| 61 | `internal/server/container_server.go:1781` | operator-set | peer id from the operator's cluster configuration |
| 62 | `internal/server/container_server.go:1785` | operator-set | peer id from the operator's cluster configuration |
| 63 | `internal/server/container_server.go:1798` | tenant-controlled | username from the request plus a peer failure reason |
| 64 | `internal/server/container_server.go:2437` | tenant-controlled | username from the request plus a peer failure reason |
| 65 | `internal/server/container_server.go:2451` | operator-set | peer id from the operator's cluster configuration |
| 66 | `internal/server/container_server.go:2454` | tenant-controlled | peer response body may echo the tenant's box name |
| 67 | `internal/server/container_server.go:2504` | tenant-controlled | username from the request plus a peer failure reason |
| 68 | `internal/server/container_server.go:2510` | operator-set | peer id from the operator's cluster configuration |
| 69 | `internal/server/container_server.go:2513` | tenant-controlled | peer response body may echo the tenant's box name |
| 70 | `internal/server/container_server.go:4308` | internal | GPU probe detail produced by the daemon's own probe |
| 71 | `internal/server/container_server.go:5440` | tenant-controlled | owner username from the request plus a peer failure reason |
| 72 | `internal/server/container_server.go:5455` | operator-set | peer id from the operator's cluster configuration |
| 73 | `internal/server/container_server.go:5458` | tenant-controlled | peer response body may echo the tenant's box name |
| 74 | `internal/server/container_server.go:5517` | tenant-controlled | owner username from the request plus a peer failure reason |
| 75 | `internal/server/container_server.go:5523` | operator-set | peer id from the operator's cluster configuration |
| 76 | `internal/server/container_server.go:5526` | operator-set | peer id from the operator's cluster configuration |
| 77 | `internal/server/container_server.go:5566` | tenant-controlled | owner username from the request plus a peer failure reason |
| 78 | `internal/server/container_server.go:5572` | operator-set | peer id from the operator's cluster configuration |
| 79 | `internal/server/container_server.go:5575` | operator-set | peer id from the operator's cluster configuration |
| 80 | `internal/server/container_snapshot.go:142` | tenant-controlled | box name derived from the tenant username |
| 81 | `internal/server/core_services.go:621` | internal | release tag built from the daemon's own version |
| 82 | `internal/server/core_services.go:633` | operator-set | download URL built from the daemon's release configuration |
| 83 | `internal/server/core_services.go:707` | internal | Caddy module name from a compiled-in list |
| 84 | `internal/server/core_services.go:1315` | internal | Incus state string for a core service LXC |
| 85 | `internal/server/core_services_grafana_admin.go:65` | operator-set | file path from daemon configuration |
| 86 | `internal/server/core_services_postgres_access.go:44` | operator-set | remote address from daemon configuration |
| 87 | `internal/server/credential_watch.go:53` | internal | engine name from a compiled-in constant |
| 88 | `internal/server/crew_graph_runtime.go:195` | tenant-controlled | error text reported by a tenant's crew node run |
| 89 | `internal/server/crew_proof_pack.go:75` | tenant-controlled | destination path and box name come from the crew's box |
| 90 | `internal/server/crew_proof_pack.go:78` | tenant-controlled | file path and box name come from the crew's box |
| 91 | `internal/server/crew_run_store.go:183` | tenant-controlled | crew run id may be supplied by the caller |
| 92 | `internal/server/crew_run_store.go:199` | tenant-controlled | crew run id may be supplied by the caller |
| 93 | `internal/server/crew_run_store.go:211` | tenant-controlled | crew run id may be supplied by the caller |
| 94 | `internal/server/crew_run_store.go:217` | tenant-controlled | crew run id may be supplied by the caller |
| 95 | `internal/server/crew_run_store.go:272` | tenant-controlled | skill run id may be supplied by the caller |
| 96 | `internal/server/crew_server.go:288` | tenant-controlled | box name derived from the tenant username |
| 97 | `internal/server/crew_server.go:495` | tenant-controlled | artifact error text from a tenant's agent |
| 98 | `internal/server/crew_server.go:560` | tenant-controlled | crew edge ids are set in the tenant's crew definition |
| 99 | `internal/server/crew_server.go:594` | tenant-controlled | crew role name from the tenant's crew definition |
| 100 | `internal/server/crew_server.go:611` | tenant-controlled | box name derived from the tenant's skill ids |
| 101 | `internal/server/domain_resolver_dns.go:97` | tenant-controlled | hostname is a domain the tenant routes to |
| 102 | `internal/server/domain_resolver_dns.go:193` | tenant-controlled | hostname is a domain the tenant routes to; RCode is a library constant |
| 103 | `internal/server/dual_server.go:546` | operator-set | certificate directory from daemon configuration |
| 104 | `internal/server/dual_server.go:4047` | operator-set | listen address from daemon configuration |
| 105 | `internal/server/encrypted_create.go:173` | operator-set | key-custody directory from daemon configuration |
| 106 | `internal/server/encryption_hooks.go:111` | tenant-controlled | box name derived from the tenant username |
| 107 | `internal/server/encryption_hooks.go:117` | tenant-controlled | box name derived from the tenant username |
| 108 | `internal/server/encryption_hooks.go:125` | tenant-controlled | pool and box names derived from the tenant username |
| 109 | `internal/server/encryption_hooks.go:128` | tenant-controlled | box and pool names derived from the tenant username |
| 110 | `internal/server/encryption_hooks.go:132` | tenant-controlled | pool and box names derived from the tenant username |
| 111 | `internal/server/encryption_hooks.go:217` | tenant-controlled | tenant name from the create request |
| 112 | `internal/server/encryption_hooks.go:243` | tenant-controlled | dataset path derived from the tenant name |
| 113 | `internal/server/encryption_hooks.go:251` | tenant-controlled | dataset path derived from the tenant name |
| 114 | `internal/server/encryption_hooks.go:254` | tenant-controlled | dataset path derived from the tenant name |
| 115 | `internal/server/encryption_hooks.go:261` | tenant-controlled | dataset path derived from the tenant name |
| 116 | `internal/server/encryption_hooks.go:266` | tenant-controlled | dataset path derived from the tenant name |
| 117 | `internal/server/encryption_hooks.go:287` | tenant-controlled | dataset path derived from the tenant name |
| 118 | `internal/server/encryption_hooks.go:297` | tenant-controlled | pool name derived from the tenant name |
| 119 | `internal/server/encryption_hooks.go:301` | tenant-controlled | pool and dataset names derived from the tenant name |
| 120 | `internal/server/encryption_hooks.go:310` | tenant-controlled | pool and dataset names derived from the tenant name |
| 121 | `internal/server/encryption_hooks.go:326` | tenant-controlled | box name derived from the tenant username |
| 122 | `internal/server/encryption_hooks.go:339` | tenant-controlled | box name derived from the tenant username |
| 123 | `internal/server/encryption_hooks.go:345` | tenant-controlled | box name derived from the tenant username |
| 124 | `internal/server/encryption_hooks.go:401` | tenant-controlled | box name derived from the tenant username |
| 125 | `internal/server/encryption_hooks.go:404` | tenant-controlled | box name derived from the tenant username |
| 126 | `internal/server/encryption_hooks.go:407` | tenant-controlled | box and pool names derived from the tenant username |
| 127 | `internal/server/encryption_hooks.go:469` | tenant-controlled | box name derived from the tenant username |
| 128 | `internal/server/exec_watcher.go:493` | tenant-controlled | path relative to the box's filesystem root |
| 129 | `internal/server/github_upgrade.go:40` | operator-set | release tag chosen by the operator upgrade request |
| 130 | `internal/server/github_upgrade.go:96` | operator-set | release tag chosen by the operator upgrade request |
| 131 | `internal/server/github_upgrade.go:126` | internal | truncated hex checksums computed by the daemon |
| 132 | `internal/server/github_upgrade.go:141` | internal | stdout of the daemon's own downloaded binary, multi-line operator diagnostic |
| 133 | `internal/server/github_upgrade.go:174` | operator-set | release download URL from daemon configuration |
| 134 | `internal/server/guardrail_policy_server.go:329` | internal | constant action name and revision number |
| 135 | `internal/server/image_allowlist.go:86` | operator-set | environment variable name (image is already %q) |
| 136 | `internal/server/image_digest.go:91` | operator-set | environment variable name (image is already %q) |
| 137 | `internal/server/image_digest_verify.go:147` | tenant-controlled | image alias comes from the tenant's image reference (server is operator-set) |
| 138 | `internal/server/image_digest_verify.go:150` | tenant-controlled | image alias comes from the tenant's image reference |
| 139 | `internal/server/image_digest_verify.go:153` | tenant-controlled | image reference and digest come from the tenant's request |
| 140 | `internal/server/image_digest_verify.go:236` | tenant-controlled | image alias comes from the tenant's image reference |
| 141 | `internal/server/image_digest_verify.go:245` | tenant-controlled | image reference fingerprint and declared digest come from the tenant's request |
| 142 | `internal/server/move_container.go:131` | operator-set | incus remote name chosen by the operator move request |
| 143 | `internal/server/move_container.go:148` | tenant-controlled | box name derived from the tenant username |
| 144 | `internal/server/move_container.go:158` | tenant-controlled | box name derived from the tenant username |
| 145 | `internal/server/move_container.go:236` | operator-set | incus remote name chosen by the operator move request |
| 146 | `internal/server/move_container.go:463` | tenant-controlled | peer response body may echo the tenant's box name |
| 147 | `internal/server/move_container.go:492` | tenant-controlled | peer response body may echo the tenant's box name |
| 148 | `internal/server/notify_server.go:197` | tenant-controlled | secret name is chosen by the tenant |
| 149 | `internal/server/otel_bearer.go:125` | operator-set | credential source label and file path from daemon configuration |
| 150 | `internal/server/otel_bearer.go:128` | operator-set | file path from daemon configuration |
| 151 | `internal/server/otel_bearer.go:132` | operator-set | credential source label and file path from daemon configuration |
| 152 | `internal/server/otel_bearer.go:136` | operator-set | file path from daemon configuration |
| 153 | `internal/server/otel_bearer.go:147` | operator-set | file path from daemon configuration |
| 154 | `internal/server/otel_bearer.go:155` | operator-set | file path from daemon configuration |
| 155 | `internal/server/passthrough_store_access.go:169` | tenant-controlled | external port and protocol label stored from the tenant's route request |
| 156 | `internal/server/peer.go:1163` | tenant-controlled | peer response body may echo the tenant's box name |
| 157 | `internal/server/peer.go:1266` | operator-set | peer id from the operator's cluster configuration |
| 158 | `internal/server/peer.go:1269` | operator-set | peer id from the operator's cluster configuration |
| 159 | `internal/server/peer.go:1272` | operator-set | peer id from the operator's cluster configuration |
| 160 | `internal/server/peer.go:1276` | operator-set | peer id from the operator's cluster configuration |
| 161 | `internal/server/peer.go:1290` | operator-set | peer id from the operator's cluster configuration |
| 162 | `internal/server/peer.go:1293` | operator-set | peer id from the operator's cluster configuration |
| 163 | `internal/server/peer.go:1303` | operator-set | peer id from the operator's cluster configuration |
| 164 | `internal/server/peer.go:1306` | operator-set | peer id from the operator's cluster configuration |
| 165 | `internal/server/peer.go:1321` | operator-set | peer id from the operator's cluster configuration |
| 166 | `internal/server/peer.go:1324` | operator-set | peer id from the operator's cluster configuration |
| 167 | `internal/server/peer.go:1332` | operator-set | peer id from the operator's cluster configuration |
| 168 | `internal/server/peer.go:1380` | operator-set | peer id from the operator's cluster configuration |
| 169 | `internal/server/peer.go:1383` | operator-set | peer id from the operator's cluster configuration |
| 170 | `internal/server/peer.go:1392` | operator-set | peer id from the operator's cluster configuration |
| 171 | `internal/server/peer.go:1395` | operator-set | peer id from the operator's cluster configuration |
| 172 | `internal/server/peer.go:1408` | operator-set | peer id from the operator's cluster configuration |
| 173 | `internal/server/peer.go:1411` | operator-set | peer id from the operator's cluster configuration |
| 174 | `internal/server/peer.go:1420` | operator-set | peer id from the operator's cluster configuration |
| 175 | `internal/server/peer.go:1423` | operator-set | peer id from the operator's cluster configuration |
| 176 | `internal/server/peer.go:1436` | operator-set | peer id from the operator's cluster configuration |
| 177 | `internal/server/peer.go:1439` | operator-set | peer id from the operator's cluster configuration |
| 178 | `internal/server/peer.go:1448` | operator-set | peer id from the operator's cluster configuration |
| 179 | `internal/server/peer.go:1451` | operator-set | peer id from the operator's cluster configuration |
| 180 | `internal/server/peer.go:1553` | internal | username is already %q; the %s is a daemon-generated peer failure reason |
| 181 | `internal/server/peer_pki.go:192` | operator-set | body from the operator's own certificate authority peer |
| 182 | `internal/server/peer_pki.go:234` | operator-set | directory path from daemon configuration |
| 183 | `internal/server/peer_pki.go:248` | operator-set | file path from daemon configuration |
| 184 | `internal/server/postgres_creds.go:132` | operator-set | environment variable name and credential file path |
| 185 | `internal/server/postgres_creds.go:135` | operator-set | environment variable name and credential file path |
| 186 | `internal/server/postgres_creds.go:139` | operator-set | environment variable name and credential file path |
| 187 | `internal/server/postgres_startup.go:133` | operator-set | duration from daemon configuration and a Postgres probe error |
| 188 | `internal/server/prepare_encrypted_migration.go:119` | tenant-controlled | box name derived from the tenant username |
| 189 | `internal/server/prepare_encrypted_migration.go:126` | tenant-controlled | box name derived from the tenant username |
| 190 | `internal/server/prepare_encrypted_migration.go:171` | tenant-controlled | box name derived from the tenant username |
| 191 | `internal/server/privileged_policy.go:114` | operator-set | environment variable name and its operator-set value |
| 192 | `internal/server/process_kill.go:101` | tenant-controlled | box name derived from the tenant username |
| 193 | `internal/server/process_kill.go:104` | tenant-controlled | box name derived from the tenant username |
| 194 | `internal/server/process_kill.go:112` | tenant-controlled | box name derived from the tenant username |
| 195 | `internal/server/process_kill.go:116` | tenant-controlled | box name derived from the tenant username |
| 196 | `internal/server/process_kill.go:138` | tenant-controlled | box name derived from the tenant username |
| 197 | `internal/server/process_responder.go:792` | internal | action is a protobuf enum name |
| 198 | `internal/server/process_responder.go:810` | internal | action is a protobuf enum name |
| 199 | `internal/server/process_responder.go:868` | tenant-controlled | box name derived from the tenant username (action is an enum) |
| 200 | `internal/server/process_responder.go:876` | tenant-controlled | box name derived from the tenant username |
| 201 | `internal/server/process_responder.go:1246` | tenant-controlled | box name stored on the detection row |
| 202 | `internal/server/recipe_server.go:1002` | tenant-controlled | protocol label from the tenant's recipe request |
| 203 | `internal/server/recipe_server.go:1007` | tenant-controlled | container name of another tenant's route echoed into the error |
| 204 | `internal/server/recipe_workspace.go:45` | tenant-controlled | stderr of a command run in the recipe workspace box |
| 205 | `internal/server/recipe_workspace.go:57` | internal | constant parameter name |
| 206 | `internal/server/retention_server.go:348` | internal | audit action constant |
| 207 | `internal/server/rewrap_container.go:132` | tenant-controlled | box name derived from the tenant username |
| 208 | `internal/server/run_log.go:156` | tenant-controlled | stderr of a command run inside the box |
| 209 | `internal/server/sdlc_standard.go:31` | operator-set | environment variable name |
| 210 | `internal/server/sdlc_standard.go:35` | operator-set | environment variable name |
| 211 | `internal/server/secrets_delivery.go:80` | tenant-controlled | delivery mode comes from the tenant's secret request |
| 212 | `internal/server/security_server.go:322` | operator-set | peer id from the operator's cluster configuration |
| 213 | `internal/server/security_server.go:334` | tenant-controlled | box name from the request plus a peer failure reason |
| 214 | `internal/server/security_server.go:348` | tenant-controlled | box name from the request |
| 215 | `internal/server/sentinel_key_notify.go:126` | operator-set | sentinel URL from daemon configuration |
| 216 | `internal/server/sentinel_key_notify.go:132` | operator-set | sentinel URL and response snippet from the operator's own sentinel |
| 217 | `internal/server/ssh_key_registry.go:146` | internal | operation label is a compiled-in constant at every call site |
| 218 | `internal/server/store_recovery.go:324` | internal | store family service name is a compiled-in constant |
| 219 | `internal/server/tenant_offboarding.go:99` | tenant-controlled | tenant name from the offboarding request |
| 220 | `internal/server/tenant_offboarding.go:103` | tenant-controlled | tenant name and dataset derived from it |
| 221 | `internal/server/tenant_offboarding.go:113` | tenant-controlled | pool and tenant names from the offboarding request |
| 222 | `internal/server/tenant_offboarding.go:118` | tenant-controlled | pool, dataset and tenant names from the offboarding request |
| 223 | `internal/server/terminate_user_sessions.go:76` | tenant-controlled | username from the request |
| 224 | `internal/server/wait_ip.go:29` | internal | duration from daemon constants |
| 225 | `internal/server/zap_server.go:237` | tenant-controlled | report format string from the request |
| 226 | `internal/server/zap_server.go:241` | tenant-controlled | report format string from the request |
| 227 | `internal/gateway/keys_handler.go:291` | operator-set | home root path from daemon configuration |
| 228 | `internal/gateway/startup_listener.go:59` | operator-set | listen address from daemon configuration |
