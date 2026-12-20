- **The alert relay now requires authentication** (GHSA-cf82-xqrf-jcp3).
  The daemon configures its own Alertmanager on restart. If your webhook URL
  contains a credential, rotate it after upgrading.
