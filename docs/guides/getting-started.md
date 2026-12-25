# Getting started with Dream Access

[Usage](#usage) · [Standalone package](#standalone-package) · [Examples](#examples) · [Delegate to one registered agent](#delegate-to-one-registered-agent)

<a id="usage"></a>

## Usage

Choose the rule set for the authenticated organization. Resolve the resource owner and current roles on the server. A delegated request needs permission for the person and each agent in its path. A stand-in needs a current grant verified by the caller. Check membership and sponsor status again before applying a write. A self-authorized agent has only its own rules. Its sponsors do not supply their permissions.

Use comparable operation values. Keep callbacks free of side effects. A Deny verdict includes a safe reason. Treat every refusal as final for the current request.

<a id="standalone-package"></a>

## Standalone package

The [downstream project](https://github.com/TrustBound/dream_access/blob/8dcc2846f5f6806989566f6cc30144d856d21a85/scripts/consumer/gleam.toml) builds against the current checkout. It defines its own [operation type](https://github.com/TrustBound/dream_access/blob/8dcc2846f5f6806989566f6cc30144d856d21a85/scripts/consumer/src/operation.gleam). The [consumer test](https://github.com/TrustBound/dream_access/blob/8dcc2846f5f6806989566f6cc30144d856d21a85/scripts/consumer/test/access_consumer_test.gleam) imports only public modules.

1. Bind the names for reading, editing, two roles and a delegated path to trusted values. Register the version of the application's review policy.
2. Save the rules and load them against the same registrations. An edit returns the exact review reference. The application handles the review and checks authority again before a write.
3. For a shared read, keep each reader's identity and roles in a separate predicate. A missing reader prevents the read. Your store enforces every predicate in the same query.
4. A member may act through the registered agent. Replacing the agent with a different reference produces a refusal. The comparison helper can test that verdict without exposing its message.
5. Before constructing a stand-in actor, validate the current grant in the application. The shared read and audit retain the original grant and path. Losing the owner’s role prevents a shared read. Adding an unauthorized helper denies the operation and keeps the full path in the audit record.

From the repository root, run `python3 scripts/check-consumer.py` to build and execute this example. The check reports [all resolved packages](https://github.com/TrustBound/dream_access/blob/8dcc2846f5f6806989566f6cc30144d856d21a85/scripts/consumer/manifest.toml) so you can verify the boundary independently of the library's development tools.

<a id="examples"></a>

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
  create_agent_ref, create_any_agent_matcher, directly, permission, role, rules,
  through,
}
import dream_uuid.{namespace_url}
import gleam/option.{None}

pub fn paths() -> Verdict {
  // A fixture for the stable UUID loaded by the harness.
  let indexer = create_agent_ref(namespace_url)
  let member = role("member")
  let policy =
    rules()
    |> allow(directly(member), to: permission("read"))
    |> allow(through(member, indexer), to: permission("read"))
    |> allow(member, to: permission("list"))
    |> allow(create_any_agent_matcher(member), to: permission("list"))
  let person = Principal("sam", "studio", ["member"])
  let actor = Actor(ForPerson(person), [indexer])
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
  create_agent_ref, itself, permission, rules,
}
import dream_uuid.{namespace_url}
import gleam/option.{None}

pub fn self() -> Verdict {
  // A fixture for the stable UUID loaded by the harness.
  let indexer = create_agent_ref(namespace_url)
  let policy = rules() |> allow(itself(indexer), to: permission("list"))
  let sponsor = Principal("sam", "studio", [])
  let actor = Actor(AsItself(indexer, "studio", [sponsor]), [])
  authorize_action(policy, actor, Action("list", "studio", None))
  // -> Allow
}
```

An Ask is an outstanding requirement. The caller chooses how to present the question, combine requirements and verify evidence for this action. Never perform a write on an Ask. A denial takes precedence over review, and a plain allow cannot discard a review. A policy reference identifies a specific implementation and version supplied by the application.

Within one evaluation, a personal rule can match again at each helper. Its review remains in the audit record once, at the first matching path. Separate rules that name the same reviewer still contribute separate evidence. The harness decides how to satisfy those requirements. Keep the rule snapshot alongside the audit record because rule positions belong to that snapshot.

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

An organization can require an explicit agent rule (NeedsRule), allow a person to delegate ordinary permissions (Inherits), or ask a named reviewer (AsksFirst). NeedsRule applies when the caller omits the setting. The person must have permission first. Direct-only permissions stay direct. Each delegation checks the current path and carries existing review requirements forward. Self-authorized agents never borrow sponsor permissions.

A permission naming an agent and operation still requires its role, ownership and conditions. A failed condition cannot be replaced with inherited access. A rule for a different operation does not name the agent for the current check. A matching explicit denial or review requirement remains in effect even alongside another grant.

### Choose review for an unnamed agent <a href="https://github.com/TrustBound/dream_access/blob/1.0.0/test/snippets/delegation.gleam"><img align="right" alt="Tested snippet" src="https://img.shields.io/badge/%F0%9F%A7%AA_tested-snippet-lightgreen.svg?style=flat-square"></a>

```gleam
import dream_access.{
  type Verdict, Action, Actor, AsksFirst, ForPerson, Principal, allow,
  authorize_action, create_agent_ref, permission, role, rules, set_agent_default,
}
import dream_uuid.{namespace_url}
import gleam/option.{None}

pub fn delegation() -> Verdict {
  // A fixture for the stable UUID loaded by the harness.
  let assistant = create_agent_ref(namespace_url)
  let policy =
    rules()
    |> set_agent_default(AsksFirst(role("reviewer")))
    |> allow(role("member"), to: permission("read"))
  let person = Principal("sam", "studio", ["member"])
  let actor = Actor(ForPerson(person), [assistant])
  authorize_action(policy, actor, Action("read", "studio", None))
  // -> Ask(AnsweredBy(role("reviewer")))
}
```

### Keep the mode when rebuilding rules <a href="https://github.com/TrustBound/dream_access/blob/1.0.0/test/snippets/reload.gleam"><img align="right" alt="Tested snippet" src="https://img.shields.io/badge/%F0%9F%A7%AA_tested-snippet-lightgreen.svg?style=flat-square"></a>

```gleam
import dream_access.{
  type Rules, Inherits, allow, get_agent_default, permission, role, rules,
  set_agent_default,
}

pub fn reload() -> Rules(String) {
  let current = rules() |> set_agent_default(Inherits)
  rules()
  |> set_agent_default(get_agent_default(current))
  |> allow(role("member"), to: permission("read"))
}
```

Validate each many-row operation when loading rules. A condition or approval binding needs an individual action check. A denial on owned items cannot be expressed as a grant on all rows, so it yields NoAccess. Enforce the organization and item audience even when a full scope or an owner match applies. A self-authorized agent receives no person roles from its sponsors.

### Validate a many-row operation <a href="https://github.com/TrustBound/dream_access/blob/1.0.0/test/snippets/queryable.gleam"><img align="right" alt="Tested snippet" src="https://img.shields.io/badge/%F0%9F%A7%AA_tested-snippet-lightgreen.svg?style=flat-square"></a>

```gleam
import dream_access.{
  type QuerySupport, add_approval, allow, anyone, ask, permission, role, rules,
  validate_access,
}

pub fn queryable() -> QuerySupport {
  let check = ask(answered_by: role("reviewer"))
  let policy =
    rules() |> allow(anyone(), to: add_approval(permission("edit"), check))
  validate_access(policy, "edit")
}
```

### Scope rows to the current owner <a href="https://github.com/TrustBound/dream_access/blob/1.0.0/test/snippets/scope.gleam"><img align="right" alt="Tested snippet" src="https://img.shields.io/badge/%F0%9F%A7%AA_tested-snippet-lightgreen.svg?style=flat-square"></a>

```gleam
import dream_access.{
  type Access, Actor, ForPerson, Principal, allow, authorize_access, owner,
  permission, rules,
}

pub fn scope() -> Access {
  let policy = rules() |> allow(owner(), to: permission("read"))
  let person = Principal("kim", "studio", ["editor"])
  authorize_access(policy, Actor(ForPerson(person), []), "read")
  // -> OwnAccess("studio", "kim")
}
```

Register a stable name for each typed operation and complete matcher, including delegation paths and reviewers. Save only rules without code conditions. Keep the trusted registry separate from the stored JSON and never reassign a name to a different meaning. At load time, deny the request on any error. Authenticate the source and organization in the harness. Keep base denials and review requirements in force.

### Restore rules by registered name <a href="https://github.com/TrustBound/dream_access/blob/1.0.0/test/snippets/saved.gleam"><img align="right" alt="Tested snippet" src="https://img.shields.io/badge/%F0%9F%A7%AA_tested-snippet-lightgreen.svg?style=flat-square"></a>

```gleam
import dream_access.{
  type RuleFault, type Verdict, Action, Actor, ForPerson, Principal, allow,
  authorize_action, create_rule_names, deserialize_rules, permission, role,
  rules, serialize_rules,
}
import dream_errors.{type Error}
import gleam/option.{None}
import gleam/result.{try}

pub fn saved() -> Result(Verdict, Error(RuleFault)) {
  let editor = role("editor")
  use names <- try(
    create_rule_names(operations: [#("read", "read")], matchers: [
      #("editor", editor),
    ]),
  )
  let policy = rules() |> allow(editor, to: permission("read"))
  use encoded <- try(serialize_rules(policy, using: names))
  use restored <- try(deserialize_rules(encoded, using: names))
  let actor = Actor(ForPerson(Principal("lee", "lab", ["editor"])), [])
  Ok(authorize_action(restored, actor, Action("read", "lab", None)))
}
```

To combine organization entries with rules in code, validate the full stored source against current registrations first. Use `add_rule_entries` to copy the entries in declaration order into the receiving policy. The receiving policy keeps its selected agent mode. A source's agent mode is separate from its entries. An explicit denial or a required review in either set still applies.

### Add verified entries to a base policy <a href="https://github.com/TrustBound/dream_access/blob/1.0.0/test/snippets/apply_saved_entries.gleam"><img align="right" alt="Tested snippet" src="https://img.shields.io/badge/%F0%9F%A7%AA_tested-snippet-lightgreen.svg?style=flat-square"></a>

```gleam
import dream_access.{
  type RuleFault, type RuleNames, type Rules, add_rule_entries,
  deserialize_rules,
}
import dream_errors.{type Error}
import gleam/result.{try}

pub fn apply_saved_entries(
  base: Rules(operation),
  saved: String,
  names: RuleNames(operation),
) -> Result(Rules(operation), Error(RuleFault)) {
  use local <- try(deserialize_rules(saved, using: names))
  Ok(add_rule_entries(base, from: local))
}
```

Resolve the source under the current organization. If a registration fails, stop the operation. Never continue with a partial policy. Rebuild from the original base after a change and retain the combined snapshot for audit positions.

The application identifies recipients, reloads current membership and checks delegated grants. Include every reader, passing None for missing authority. An empty list means the accountable actor alone. In one store query, require the organization, ownership scope and item audience to match independently for each reader. A support reader and a finance reader can share an item open to either role. A finance-only item fails the support predicate. An agent acting as itself has no sponsor roles or person ownership.

### Compile the current audience <a href="https://github.com/TrustBound/dream_access/blob/1.0.0/test/snippets/audience.gleam"><img align="right" alt="Tested snippet" src="https://img.shields.io/badge/%F0%9F%A7%AA_tested-snippet-lightgreen.svg?style=flat-square"></a>

```gleam
import dream_access.{
  type AudienceAccess, Actor, ForPerson, Principal, allow, authorize_audience,
  permission, role, rules,
}
import gleam/option.{Some}

pub fn audience() -> AudienceAccess {
  let policy =
    rules()
    |> allow(role("support"), to: permission("read"))
    |> allow(role("finance"), to: permission("read"))
  let lee = Actor(ForPerson(Principal("lee", "lab", ["support"])), [])
  let kim = Actor(ForPerson(Principal("kim", "lab", ["finance"])), [])
  authorize_audience(policy, "read", by: lee, readers: [Some(kim)])
}
```

Register each policy ID and version that the harness can currently resolve. A stored rule references that exact pair. Retiring a version makes the load fail until the application deliberately migrates the rule or restores the registration. A reviewer with a similar role name cannot replace a missing policy. The harness still decides how to collect and verify review evidence.

### Load a versioned review requirement <a href="https://github.com/TrustBound/dream_access/blob/1.0.0/test/snippets/versions.gleam"><img align="right" alt="Tested snippet" src="https://img.shields.io/badge/%F0%9F%A7%AA_tested-snippet-lightgreen.svg?style=flat-square"></a>

```gleam
import dream_access.{
  type RuleFault, type Verdict, Action, Actor, ForPerson, Principal,
  ReviewPolicyRef, add_approval, add_review_policy, allow, anyone,
  authorize_action, create_review_requirement, create_rule_names,
  deserialize_rules, permission, rules, serialize_rules,
}
import dream_errors.{type Error}
import gleam/option.{None}
import gleam/result.{try}

pub fn versions() -> Result(Verdict, Error(RuleFault)) {
  let reference = ReviewPolicyRef("purchase", "spring")
  use registry <- try(
    create_rule_names(operations: [#("purchase", "purchase")], matchers: [
      #("member", anyone()),
    ]),
  )
  let names = registry |> add_review_policy(reference)
  let review = create_review_requirement(policy: reference)
  let policy =
    rules()
    |> allow(anyone(), to: permission("purchase") |> add_approval(review))
  use saved <- try(serialize_rules(policy, using: names))
  use restored <- try(deserialize_rules(saved, using: names))
  let actor = Actor(ForPerson(Principal("lee", "lab", [])), [])
  Ok(authorize_action(restored, actor, Action("purchase", "lab", None)))
}
```

Use authorize_with_audit instead of a separate verdict check when recording evidence. Keep the full record private and store the policy snapshot identity alongside it. MatchedRule positions follow the newest-first order of saved entries. The actor path can extend beyond the deciding link. Combined records preserve both review sources. For tests, pass only the comparison to the reporter. Equal summaries in a Different result mean the private values differed.

### Retain the deciding rule <a href="https://github.com/TrustBound/dream_access/blob/1.0.0/test/snippets/audit.gleam"><img align="right" alt="Tested snippet" src="https://img.shields.io/badge/%F0%9F%A7%AA_tested-snippet-lightgreen.svg?style=flat-square"></a>

```gleam
import dream_access.{
  type AuditRecord, Action, Actor, ForPerson, Principal, allow,
  authorize_with_audit, permission, role, rules,
}
import gleam/option.{None}

pub fn audit() -> AuditRecord(String) {
  let policy = rules() |> allow(role("reviewer"), to: permission("read"))
  let actor = Actor(ForPerson(Principal("lee", "lab", ["reviewer"])), [])
  authorize_with_audit(policy, actor, Action("read", "lab", None))
}
```

### Compare private decisions safely <a href="https://github.com/TrustBound/dream_access/blob/1.0.0/test/snippets/comparisons.gleam"><img align="right" alt="Tested snippet" src="https://img.shields.io/badge/%F0%9F%A7%AA_tested-snippet-lightgreen.svg?style=flat-square"></a>

```gleam
import dream_access.{type AuditRecord, Allow, MatchedRule, role}
import dream_access/testing.{type Comparison, match_basis, match_verdict}

pub fn comparisons(
  record: AuditRecord(operation),
) -> #(Comparison, Comparison) {
  #(
    match_verdict(record.verdict, Allow),
    match_basis(record.basis, MatchedRule(0, role("reviewer"), [])),
  )
}
```

Pass an opaque AgentRef to through, itself and every actor path. Load its UUID from trusted registration data and keep the identifier stable when the display name changes. Never derive the ID from a label. Reject unknown or retired identities before constructing an actor. Stored rules now include the UUIDs of their agent matchers. Re-author old name-only agent rules against verified identities before loading them. Ordinary role references keep their wire form.

### Use a stable agent reference <a href="https://github.com/TrustBound/dream_access/blob/1.0.0/test/snippets/identity.gleam"><img align="right" alt="Tested snippet" src="https://img.shields.io/badge/%F0%9F%A7%AA_tested-snippet-lightgreen.svg?style=flat-square"></a>

```gleam
import dream_access.{
  type Matcher, anyone, create_agent_ref, get_agent_id, through,
}
import dream_uuid.{type Uuid}

pub fn identity(stored_id: Uuid) -> #(Matcher, Uuid) {
  let support = create_agent_ref(stored_id)
  #(through(anyone(), support), get_agent_id(support))
}
```

<a id="delegate-to-one-registered-agent"></a>

## Delegate to one registered agent

Write `through(anyone(), key)` to keep the scope of a delegation visible during review. In the example, the first rule gives members personal permission. The second lets an eligible person exercise that permission through the agent identified by `key`. A nonmember gains nothing. Another agent still needs its own permission under NeedsRule. An explicit denial still wins.

The caller resolves the key from a trusted registration. Replace `anyone()` with `owner()` to restrict delegation to the owner. Use `create_any_agent_matcher(person)` for the different case of one subject through any agent. The two choices concern different parts of the actor.

### Allow eligible people through one agent <a href="https://github.com/TrustBound/dream_access/blob/1.0.0/test/snippets/explicit_delegation.gleam"><img align="right" alt="Tested snippet" src="https://img.shields.io/badge/%F0%9F%A7%AA_tested-snippet-lightgreen.svg?style=flat-square"></a>

```gleam
import dream_access.{
  type AgentRef, type Rules, allow, anyone, permission, role, rules, through,
}

pub fn explicit_delegation(
  key: AgentRef,
  operation: operation,
) -> Rules(operation) {
  rules()
  |> allow(role("member"), to: permission(operation))
  |> allow(through(anyone(), key), to: permission(operation))
}
```
