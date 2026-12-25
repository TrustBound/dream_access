# Dream Access 1.0.0 Release Notes

**Release Date:** Unreleased

Draft. The package has not been published.

## Key Highlights

Dream Access evaluates typed permissions for people and agents. The caller supplies verified facts and decides how to act on the verdict. No server, account service or database starts.

## What's New

- Keep distinct review rules with the same reviewer and carry an inherited personal requirement only once through a chain of agents.

- Verify stand-in evidence in the independent consumer after rule restoration, owner role loss and an unauthorized helper hop.

- Before publishing, run `make check-registration`. It verifies that the installed Dream Standards rules flag both a self-dependency and an unshared public error for this package. Missing registration fails this separate check. Normal development uses `make check`.

- Add verified rule entries with `add_rule_entries` while preserving the receiving policy’s delegation mode, denials and approval requirements.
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

## Testing

Run `make check` and `python3 scripts/verify-checks.py` on the candidate. Record the standalone consumer’s resolved packages and verify Dream Standards registration before publication. Record measured results and the test machine here before tagging.

## Upgrading

### Migration Guide

This will be the first release.

## Documentation

The generated guide index opens Getting started, and each contents link leads to its section. The package checks verify these links in the built HTML.

Read the [getting started guide](../docs/guides/getting-started.md).

## Community

[Report an issue](https://github.com/TrustBound/dream_access/issues) or see the [security policy](../SECURITY.md) for a confidential report.
