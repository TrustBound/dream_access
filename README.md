# Dream Access

## What is Dream Access?

Dream Access evaluates typed permissions for people and agents. The caller supplies verified facts and decides how to act on the verdict. No server, account service or database starts.

## Features

- Permit delegation through one registered agent while checking the caller’s own permissions.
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

## A Quick Example

### Check an operation <a href="https://github.com/TrustBound/dream_access/blob/1.0.0/test/snippets/basic.gleam"><img align="right" alt="Tested snippet" src="https://img.shields.io/badge/%F0%9F%A7%AA_tested-snippet-lightgreen.svg?style=flat-square"></a> <a href="https://github.com/TrustBound/dream_access/blob/1.0.0/docs/guides/getting-started.md#check-an-operation-"><img align="right" alt="Guide: Getting started with Dream Access" title="Guide: Getting started with Dream Access" src="https://img.shields.io/badge/%F0%9F%93%96_read-guide-blue.svg?style=flat-square"></a>

```gleam
import dream_access.{
  type Verdict, Action, Actor, ForPerson, Principal, allow, anyone,
  authorize_action, deny, permission, role, rules,
}
import gleam/option.{None}

type Operation {
  Read
}

pub fn basic() -> Verdict {
  let policy =
    rules()
    |> allow(anyone(), to: permission(Read))
    |> deny(role("guest"), to: permission(Read))
  let person = Principal("sam", "studio", ["guest"])
  authorize_action(
    policy,
    Actor(ForPerson(person), []),
    Action(Read, "studio", None),
  )
  // -> Deny("An explicit deny rule applies.")
}
```

## Installation

The first release is in development. Check out the release branch and run `make check` in the repository. After publication, install the package with `gleam add dream_access`.

## Guides

[Getting started](docs/guides/getting-started.md) covers rules, delegation, review and shared readers. The [standalone consumer](https://github.com/TrustBound/dream_access/blob/8dcc2846f5f6806989566f6cc30144d856d21a85/scripts/consumer/test/access_consumer_test.gleam) shows how a separate Gleam package can combine those features.

## Requirements

CI uses Gleam 1.19.2 and Erlang/OTP 28 with native coverage. The runtime dependencies are `dream_errors`, `dream_uuid`, `gleam_json` and `gleam_stdlib`. You can use Dream Access independently of Dream Agent and the Dream web framework.

## About Dream

Part of the [Dream](https://github.com/TrustBound/dream) family of open-source Gleam packages, maintained by the Dream Team.

## Contributing

Read [Contributing](CONTRIBUTING.md) and the [generated instructions](AGENTS.md).

## License

[MIT](LICENSE)
