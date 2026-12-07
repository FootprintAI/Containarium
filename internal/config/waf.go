package config

// EnvWAFIngress turns on the ingress WAF. It uses the shared truthy convention
// (1/true/yes/on) at its read site. The in-host WAF is not configured through
// the daemon's environment: it is its own process, `containarium waf serve`.
const EnvWAFIngress = "CONTAINARIUM_WAF_INGRESS"
