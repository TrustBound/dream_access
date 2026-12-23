# Getting started with Dream Access

[Usage](#usage) · [Examples](#examples)

## Usage

Choose the rule set for the authenticated organization. Resolve the resource owner and current roles on the server. A delegated request needs permission for the person and each agent in its path. A stand-in needs a current grant verified by the caller. Check membership and sponsor status again before applying a write. A self-authorized agent has only its own rules. Its sponsors do not supply their permissions.

Use comparable operation values. Keep callbacks free of side effects. A Deny verdict includes a safe reason. Treat every refusal as final for the current request.

## Examples

### Check an operation <a href="https://github.com/TrustBound/dream_access/blob/1.0.0/test/snippets/basic.gleam"><img align="right" alt="Tested snippet" src="https://img.shields.io/badge/%F0%9F%A7%AA_tested-snippet-lightgreen.svg?style=flat-square"></a>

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

### Delegate to a named agent <a href="https://github.com/TrustBound/dream_access/blob/1.0.0/test/snippets/paths.gleam"><img align="right" alt="Tested snippet" src="https://img.shields.io/badge/%F0%9F%A7%AA_tested-snippet-lightgreen.svg?style=flat-square"></a>

```gleam
import dream_access.{
  type Verdict, Action, Actor, ForPerson, Principal, allow, authorize_action,
  create_any_agent_matcher, directly, permission, role, rules, through,
}
import gleam/option.{None}

pub fn paths() -> Verdict {
  let member = role("member")
  let policy =
    rules()
    |> allow(directly(member), to: permission("read"))
    |> allow(through(member, "indexer"), to: permission("read"))
    |> allow(member, to: permission("list"))
    |> allow(create_any_agent_matcher(member), to: permission("list"))
  let person = Principal("sam", "studio", ["member"])
  let actor = Actor(ForPerson(person), ["indexer"])
  authorize_action(policy, actor, Action("read", "studio", None))
  // -> Allow
}
```

### Check the owner and current facts <a href="https://github.com/TrustBound/dream_access/blob/1.0.0/test/snippets/condition.gleam"><img align="right" alt="Tested snippet" src="https://img.shields.io/badge/%F0%9F%A7%AA_tested-snippet-lightgreen.svg?style=flat-square"></a>

```gleam
import dream_access.{
  type Action, type Actor, type Verdict, Action, Actor, ForPerson, Principal,
  allow, authorize_action, owner, permission, rules, when,
}
import gleam/option.{Some}

pub fn condition() -> Verdict {
  let policy =
    rules() |> allow(owner(), to: when(permission("edit"), is_personal))
  let actor = Actor(ForPerson(Principal("sam", "studio", [])), [])
  authorize_action(policy, actor, Action("edit", "studio", Some("sam")))
  // -> Allow
}

fn is_personal(actor: Actor, action: Action(String)) -> Bool {
  actor.through == [] && action.organization == "studio"
}
```

### Authorize an independent agent <a href="https://github.com/TrustBound/dream_access/blob/1.0.0/test/snippets/self.gleam"><img align="right" alt="Tested snippet" src="https://img.shields.io/badge/%F0%9F%A7%AA_tested-snippet-lightgreen.svg?style=flat-square"></a>

```gleam
import dream_access.{
  type Verdict, Action, Actor, AsItself, Principal, allow, authorize_action,
  itself, permission, rules,
}
import gleam/option.{None}

pub fn self() -> Verdict {
  let policy = rules() |> allow(itself("indexer"), to: permission("list"))
  let sponsor = Principal("sam", "studio", [])
  let actor = Actor(AsItself("indexer", "studio", [sponsor]), [])
  authorize_action(policy, actor, Action("list", "studio", None))
  // -> Allow
}
```

An Ask is an outstanding requirement. The caller chooses how to present the question, combine requirements and verify evidence for this action. Never perform a write on an Ask. A denial takes precedence over review, and a plain allow cannot discard a review. A policy reference identifies a specific implementation and version supplied by the application.

### Request a reviewer without starting a queue <a href="https://github.com/TrustBound/dream_access/blob/1.0.0/test/snippets/review.gleam"><img align="right" alt="Tested snippet" src="https://img.shields.io/badge/%F0%9F%A7%AA_tested-snippet-lightgreen.svg?style=flat-square"></a>

```gleam
import dream_access.{
  type Verdict, Action, Actor, ForPerson, Principal, add_approval, allow, anyone,
  ask, authorize_action, permission, role, rules,
}
import gleam/option.{None}

pub fn review() -> Verdict {
  let approval = ask(answered_by: role("reviewer"))
  let policy =
    rules() |> allow(anyone(), to: add_approval(permission("edit"), approval))
  let actor = Actor(ForPerson(Principal("sam", "studio", [])), [])
  authorize_action(policy, actor, Action("edit", "studio", None))
  // -> Ask(approval)
}
```

### Bind a specific application policy version <a href="https://github.com/TrustBound/dream_access/blob/1.0.0/test/snippets/policy.gleam"><img align="right" alt="Tested snippet" src="https://img.shields.io/badge/%F0%9F%A7%AA_tested-snippet-lightgreen.svg?style=flat-square"></a>

```gleam
import dream_access.{type Approval, ReviewPolicyRef, create_review_requirement}

pub fn policy() -> Approval {
  create_review_requirement(policy: ReviewPolicyRef("editorial", "v2"))
  // -> ByPolicy(ReviewPolicyRef("editorial", "v2"))
}
```
