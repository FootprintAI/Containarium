# Server-side sshd KEX policy per OS (capture only)

Status: capture and document only. **No sshd configuration is changed by
this document or by the sprint that produced it** (#3962, part of #3973).
It complements `SSH-PQ-CRYPTO-INVENTORY.md`.

## Why there is no fixed `KexAlgorithms` line

- A `KexAlgorithms` line naming an algorithm the installed OpenSSH does
  not know makes sshd reject its whole config. On a box that locks the
  owner out.
- Changing the managed box policy file changes its marker, so the posture
  reconciler re-applies it to every existing box.
- The RHEL family sets crypto algorithms through system crypto-policies;
  a static line in `sshd_config` fights that mechanism.

## Capture procedure

Run inside each supported box image and on each host OS image. All
commands are read-only.

```bash
ssh -V
ssh -Q kex                      # what the local OpenSSH can name
# sshd -T needs a host key and a connection context:
ssh-keygen -q -t ed25519 -N "" -f /tmp/probe-key
sshd -T -f /dev/null -h /tmp/probe-key -C user=x,host=h,addr=127.0.0.1 \
  | grep -E '^(kexalgorithms|ciphers|macs|allowagentforwarding)'
rm -f /tmp/probe-key /tmp/probe-key.pub
# RHEL family only:
update-crypto-policies --show
```

Record the result below with the OS image version and the date. Mark a
cell unverified rather than guessing it.

## Captured policy

### Ubuntu 24.04 (OpenSSH 9.6p1) - verified

`ssh -Q kex` (client) lists, among others, the SHA-1 names
`diffie-hellman-group1-sha1`, `diffie-hellman-group14-sha1` and
`diffie-hellman-group-exchange-sha1`, plus the sntrup761x25519-sha512
hybrid. It does **not** list `mlkem768x25519-sha256`.

`sshd -T` server defaults:

| Setting | Value |
| --- | --- |
| `kexalgorithms` (in order) | sntrup761x25519-sha512 hybrid, `curve25519-sha256`, the curve25519-sha256 libssh.org alias, `ecdh-sha2-nistp256/384/521`, `diffie-hellman-group-exchange-sha256`, `diffie-hellman-group16-sha512`, `diffie-hellman-group18-sha512`, `diffie-hellman-group14-sha256` |
| SHA-1 KEX offered by the server | none (the client can name them; the server default does not offer them) |
| Hybrid post-quantum | sntrup761 first. No ML-KEM |
| `macs` | still includes `hmac-sha1`, its etm variant and `umac-64` variants |
| `ciphers` | chacha20-poly1305, AES-CTR, AES-GCM |
| `allowagentforwarding` | `yes` (OpenSSH default) |

Conclusion: the OS default is already post-quantum-first with no SHA-1
KEX; a KEX line would add risk and no gain.

### Rocky Linux 9 and RHEL 9 (OpenSSH 9.9p1) - measured

Captured on 2026-12-07 in the `rockylinux:9` container image with
`openssh-server` 9.9p1-17.el9_9 and `update-crypto-policies --show` =
`DEFAULT`, using the procedure above. RHEL 9.9 was captured the same day from
the `ubi9/ubi` image (`openssh-server` 9.9p1-17.el9_9, `DEFAULT` policy) and
gives identical `kexalgorithms`, `macs` and `allowagentforwarding` values, so
one row covers both.

The client binary supports `sntrup761x25519-sha512` and
`mlkem768x25519-sha256` (`ssh -Q kex`), and also the SHA-1 names
`diffie-hellman-group1-sha1`, `diffie-hellman-group14-sha1` and
`diffie-hellman-group-exchange-sha1`. The crypto policy decides what the
server offers:

| Setting | Value |
| --- | --- |
| `kexalgorithms` (in order) | `curve25519-sha256`, the curve25519-sha256 libssh.org alias, `ecdh-sha2-nistp256/384/521`, `diffie-hellman-group-exchange-sha256`, `diffie-hellman-group14-sha256`, `diffie-hellman-group16-sha512`, `diffie-hellman-group18-sha512` |
| SHA-1 KEX offered by the server | none |
| Hybrid post-quantum | **not offered**, although the binary supports ML-KEM and sntrup761; the `DEFAULT` policy leaves them out |
| `macs` | includes `hmac-sha1`, its etm variant |
| `ciphers` | AES-GCM, chacha20-poly1305, AES-CTR |
| `allowagentforwarding` | `yes` (OpenSSH default) |

Conclusion: no SHA-1 KEX, but no post-quantum hybrid either. Offering one on
this family is a crypto-policy or subpolicy change, never a static
`KexAlgorithms` line in `sshd_config`, and it needs the policy to be
validated against the clients that connect.

### Host and sentinel OS

The backend host and sentinel use the Ubuntu 24.04 default image, so the
Ubuntu row applies. Re-capture when the image changes.

### Agent-box image

Dropbear, not OpenSSH; see `SSH-PQ-CRYPTO-INVENTORY.md` section 6.1.

## Constraints for a future change

- ML-KEM (`mlkem768x25519-sha256`) on a server needs OpenSSH 9.9+ on the
  host and in the box image. The Ubuntu 24.04 default image (9.6) does not
  have it; the Rocky 9 package (9.9) has it but its `DEFAULT` crypto policy
  does not offer it.
- A rollout must not be able to lock out an owner: probe-then-apply
  (only add names the local `ssh -Q kex` reports, validate with
  `sshd -t` before reload), or per-OS rendering at box creation only.
- On the RHEL family use a crypto-policy or subpolicy, not `sshd_config`.

## Open decision

Should the backend host sshd set `AllowAgentForwarding no`? Tenants share
that host, so a forwarded agent socket there is exposed to anyone with
root on it. The server default is `yes`; the client side pins
`ForwardAgent no` but a user can override it. Undecided; no change made.
