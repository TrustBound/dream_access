# Changelog

## Unreleased

### Fixed

- Keep distinct review rules with the same reviewer and carry an inherited personal requirement only once through a chain of agents.

- Restore section navigation and the Getting started link in the generated guides.

### Added

- Verify stand-in evidence in the independent consumer after rule restoration, owner role loss and an unauthorized helper hop.

- Before publishing, run `make check-registration`. It verifies that the installed Dream Standards rules flag both a self-dependency and an unshared public error for this package. Missing registration fails this separate check. Normal development uses `make check`.

- Add verified rule entries with `add_rule_entries` while preserving the receiving policy’s delegation mode, denials and approval requirements.
- Explain how a standalone consumer combines saved rules, delegation, shared readers and review. List all runtime dependencies.

- Verify independent public rule imports with a downstream package and check its dependency graph.

- Document and test explicit delegation through one opaque agent reference with the caller’s own permissions intact.
- Use opaque UUID-backed AgentRef values for agent matchers, actor paths and audit evidence. Reject changed or missing agent bindings in saved rules.
- Capture the deciding rule and acting path with the verdict and compare policy results without exposing private values.
- Persist exact review-policy references alongside reviewer matchers and reject unregistered versions on save and load.
- Compile the accountable actor and every current reader into separate predicates for one store query.
- Save and restore rules by registered name, preserving order, denials, delegation modes and reviewer requirements.
- Validate rules for a query and distinguish denied, owner-only and full scopes for each current actor.
- Choose explicit, inherited or review-first authority for an unnamed agent.
- Carry reviewer matchers and versioned application policies in an Ask verdict without running a queue.
- Scope roles and ownership by organization.
- Check a person and each delegation in order.
- Deny unmatched operations and respect explicit denials in any order.
- Verify tests, examples and Dream Standards locally and in GitHub Actions.
