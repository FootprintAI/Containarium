# Decision: dynamic review routing

**Status:** Proposed. Decision needed before any build work.
**Owner:** product (decision), platform (implementation).
**Related:** [agent-router.md](agent-router.md), [AGENT-TRACKER-BROKER-DESIGN.md](../AGENT-TRACKER-BROKER-DESIGN.md), [AGENT-MODEL-GATEWAY-DESIGN.md](../AGENT-MODEL-GATEWAY-DESIGN.md)

## Question

Should we route each change to a review agent based on what the change touches and how risky it is, instead of today's fixed label-to-skill mapping, and if so, should customers define those rules themselves?

## Context

- **Market signal.** Teams are asking for cheaper review (smaller models for UI and docs changes), two-tier review that cuts context, and per-task model assignment. Several want to bring their own agents. Interest in these ideas is clear. Willingness to pay is not yet shown.
- **Current state.** Routing is static. A tracker route maps one scope label to one skill (`internal/tracker/route.go`, `internal/tracker/dispatch.go`). `model:*` labels are accepted and then ignored (`internal/tracker/policy.go:40`). Tier choice (sonnet / opus / fable) exists only as a prompt-level rubric in team-level skills outside this repo. Reviewer skills are not pinned to a tier.
- **Missing inputs.** Change facts (changed paths, diff size) are not available on a tracker change. PRs are skipped by the issue dispatcher. There is no record of why a reviewer was chosen.
- **BYOA principle.** Customers supply the agents. We own dispatch, execution and verification. Any routing design has to fit that split.

## Options

| | Option | What it is | Cost | Risk |
| --- | --- | --- | --- | --- |
| A | Keep static routing | One skill per scope label; reviewer chosen by hand. | None | Cost pressure keeps growing; no answer to "cheap for UI, strong for auth". |
| B | Built-in default routing + customer overrides | We classify each change by path and risk (sensitive paths, diff size, prior findings) and pick a reviewer tier. Customers can override with their own rules and their own agents. | Medium: change facts, classifier, decision log. | Misclassification. Mitigated by biasing upward and logging every decision. |
| C | Customer-defined policy engine first | Customers write all task categories, reviewer assignments and escalation conditions before any default exists. | High: schema, editor, UI, support for rule upkeep. | Puts the burden on the customer. We learn nothing until they have written rules. |

## Recommendation

**Option B, validated first with a dry run. Do not start with C.**

Reasons:
1. Escalation rules that are generic (sensitive path, large diff, blocking finding) work for most teams without setup. That is the part customers would otherwise have to maintain.
2. Customer overrides can come later, on top of a default that already works. This keeps the BYOA split intact: they own the agents, we own the decision.
3. The first slice is small and reversible: it makes a decision and logs it, and starts nothing.

## Proposed design (if B is approved)

- A pure function `Decide(ChangeFacts, ReviewPolicy) → ReviewDecision` in a new package. The dispatcher calls it at enqueue time.
- Typed messages in proto, not string maps: change category enum, escalation signal enum, facts, rules, decision.
- The reviewer is a skill ID, so engine and model ceiling come from the existing skill manifest.
- CLI first: `containarium tracker review-policy explain <change>`. MCP is a thin wrapper.

**Slices:**
1. Add changed paths and line counts to the change lookup.
2. `Decide` with a built-in default policy, plus table tests.
3. `explain`: prints the decision and reasons, starts nothing.
4. Dispatch with escalation on blocking findings. Only after 3 is validated.
5. Customer overrides and BYOA reviewers. Only after 4 shows value.

## Validation before building slices 2–5

The biggest unknown is whether customers find hand-maintained rules painful. Test that directly, not by counting comments.

- **Replay test.** Run `explain` over a few prospects' merged PR history, if they grant access. Compare what it would have routed against what actually needed a deep review.
- **Interviews.** Ask five teams: who owns your review rules today, how often do they change, and what happened the last time a risky change went through a cheap reviewer?
- **Pain signals to watch for:** stale path globs, frequent overrides of the cheap tier, escaped defects on cheap-tier changes, nobody able to name the rule owner.

**Go / no-go:** proceed past slice 1 only if at least three of five teams report a current pain on review rules, or the replay shows a meaningful share of changes routed cheap that later needed deep review.

## Risks

- **Misrouting.** A risky change goes to a cheap reviewer. Mitigation: bias upward on uncertainty, always log the reason, and make the explain output visible to the team.
- **Scope creep into a rules editor.** Mitigation: defaults first, overrides later.
- **Vendor comparisons.** Competing tools already offer path-based review. The differentiator to test is BYOA plus identity-based dispatch, not the routing itself.

## Open questions

1. Who owns the default policy: us, or the customer's security team?
2. Do we need the explain output in the product UI, or is CLI enough for the first design partners?
3. Which tier does an unclassified change get? Proposed: the middle tier, escalating to the top tier on any signal.

## Not in scope

- Replacing the implementation router (see [agent-router.md](agent-router.md)).
- Approve / request-changes actions from the broker. These remain out of scope.
- Any customer-facing pricing decision.
