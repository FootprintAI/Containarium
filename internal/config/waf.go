package config

// EnvWAFIngress says the ingress WAF is available on the host; tenant WAF
// policies select what it inspects. It uses the shared truthy convention
// (1/true/yes/on) at its read site. The in-host WAF is not configured through
// the daemon's environment: it is its own process, `containarium waf serve`.
const EnvWAFIngress = "CONTAINARIUM_WAF_INGRESS"
