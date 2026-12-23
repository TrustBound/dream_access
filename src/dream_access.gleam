//// Pure authorization for a typed operation in one organization.
//// Supply current identities, grants and ownership from a trusted source.
//// A verdict authorizes no later write without a fresh check.

import gleam/list.{all, append, contains, fold, last}
import gleam/option.{type Option, Some}

/// The authenticated person and their current organization membership.
pub type Principal {
  /// Roles belong only to this organization.
  Principal(id: String, organization: String, roles: List(String))
}

/// The grant that the caller validated for a stand-in.
pub type GrantId {
  /// The identifier is evidence for auditing, never proof of validity.
  GrantId(String)
}

/// Whose rights apply to an operation.
pub type Authority {
  /// A person acting directly or via one or more agents.
  ForPerson(Principal)
  /// A separately authorized agent. Sponsors convey no permissions.
  AsItself(agent: String, organization: String, sponsors: List(Principal))
  /// A delegated person. The harness must validate the grant before each check.
  StandingInFor(Principal, grant: GrantId)
}

/// Keep the original authority separate from its delegation chain.
pub type Actor {
  /// Agent names appear outermost first. Direct action has an empty chain.
  Actor(authority: Authority, through: List(String))
}

/// Facts about an operation provided by the owner of the resource.
pub type Action(operation) {
  /// Use a typed operation and the owner's ID within this organization.
  Action(operation: operation, organization: String, owner: Option(String))
}

/// A subject matched by a rule.
pub opaque type Matcher {
  Anyone
  Owner
  Role(String)
  Directly(Matcher)
  Through(Matcher, String)
  ThroughAny(Matcher)
  Itself(String)
}

/// A typed operation with optional conditions evaluated on the current facts.
pub opaque type Permission(operation) {
  Permission(
    operation: operation,
    conditions: List(fn(Actor, Action(operation)) -> Bool),
  )
}

/// A set of rules scoped by the caller to one organization.
pub opaque type Rules(operation) {
  Rules(entries: List(Entry(operation)))
}

/// Permission or a safe explanation for the caller.
pub type Verdict {
  /// The request matches and no refusal applies.
  Allow
  /// A refusal never includes an identifier, role or resource value.
  Deny(reason: String)
}

type Entry(operation) {
  Entry(matcher: Matcher, permission: Permission(operation), effect: Effect)
}

type Effect {
  Permit
  Refuse
}

type Finding {
  Unmatched
  Permitted
  Refused
}

type Check(operation) {
  Check(actor: Actor, action: Action(operation), result: Finding)
}

/// Begin with an empty list. Missing permission always refuses the action.
///
/// ### Check an operation <a href="https://github.com/TrustBound/dream_access/blob/1.0.0/test/snippets/basic.gleam"><img align="right" alt="Tested snippet" src="https://img.shields.io/badge/%F0%9F%A7%AA_tested-snippet-lightgreen.svg?style=flat-square"></a>
///
/// ```gleam
/// import dream_access.{
///   type Verdict, Action, Actor, ForPerson, Principal, allow, anyone,
///   authorize_action, deny, permission, role, rules,
/// }
/// import gleam/option.{None}
///
/// type Operation {
///   Read
/// }
///
/// pub fn basic() -> Verdict {
///   let policy =
///     rules()
///     |> allow(anyone(), to: permission(Read))
///     |> deny(role("guest"), to: permission(Read))
///   let person = Principal("sam", "studio", ["guest"])
///   authorize_action(
///     policy,
///     Actor(ForPerson(person), []),
///     Action(Read, "studio", None),
///   )
///   // -> Deny("An explicit deny rule applies.")
/// }
/// ```
pub fn rules() -> Rules(operation) {
  Rules([])
}

/// Select people, including those with no roles. Self-authorized agents need their own rule.
///
/// ### Check an operation <a href="https://github.com/TrustBound/dream_access/blob/1.0.0/test/snippets/basic.gleam"><img align="right" alt="Tested snippet" src="https://img.shields.io/badge/%F0%9F%A7%AA_tested-snippet-lightgreen.svg?style=flat-square"></a>
///
/// ```gleam
/// import dream_access.{
///   type Verdict, Action, Actor, ForPerson, Principal, allow, anyone,
///   authorize_action, deny, permission, role, rules,
/// }
/// import gleam/option.{None}
///
/// type Operation {
///   Read
/// }
///
/// pub fn basic() -> Verdict {
///   let policy =
///     rules()
///     |> allow(anyone(), to: permission(Read))
///     |> deny(role("guest"), to: permission(Read))
///   let person = Principal("sam", "studio", ["guest"])
///   authorize_action(
///     policy,
///     Actor(ForPerson(person), []),
///     Action(Read, "studio", None),
///   )
///   // -> Deny("An explicit deny rule applies.")
/// }
/// ```
pub fn anyone() -> Matcher {
  Anyone
}

/// Select people holding the named role in the current organization.
///
/// ### Check an operation <a href="https://github.com/TrustBound/dream_access/blob/1.0.0/test/snippets/basic.gleam"><img align="right" alt="Tested snippet" src="https://img.shields.io/badge/%F0%9F%A7%AA_tested-snippet-lightgreen.svg?style=flat-square"></a>
///
/// ```gleam
/// import dream_access.{
///   type Verdict, Action, Actor, ForPerson, Principal, allow, anyone,
///   authorize_action, deny, permission, role, rules,
/// }
/// import gleam/option.{None}
///
/// type Operation {
///   Read
/// }
///
/// pub fn basic() -> Verdict {
///   let policy =
///     rules()
///     |> allow(anyone(), to: permission(Read))
///     |> deny(role("guest"), to: permission(Read))
///   let person = Principal("sam", "studio", ["guest"])
///   authorize_action(
///     policy,
///     Actor(ForPerson(person), []),
///     Action(Read, "studio", None),
///   )
///   // -> Deny("An explicit deny rule applies.")
/// }
/// ```
pub fn role(name: String) -> Matcher {
  Role(name)
}

/// Select the person who created this resource.
///
/// ### Check the owner and current facts <a href="https://github.com/TrustBound/dream_access/blob/1.0.0/test/snippets/condition.gleam"><img align="right" alt="Tested snippet" src="https://img.shields.io/badge/%F0%9F%A7%AA_tested-snippet-lightgreen.svg?style=flat-square"></a>
///
/// ```gleam
/// import dream_access.{
///   type Action, type Actor, type Verdict, Action, Actor, ForPerson, Principal,
///   allow, authorize_action, owner, permission, rules, when,
/// }
/// import gleam/option.{Some}
///
/// pub fn condition() -> Verdict {
///   let policy =
///     rules() |> allow(owner(), to: when(permission("edit"), is_personal))
///   let actor = Actor(ForPerson(Principal("sam", "studio", [])), [])
///   authorize_action(policy, actor, Action("edit", "studio", Some("sam")))
///   // -> Allow
/// }
///
/// fn is_personal(actor: Actor, action: Action(String)) -> Bool {
///   actor.through == [] && action.organization == "studio"
/// }
/// ```
pub fn owner() -> Matcher {
  Owner
}

/// Select a person acting directly, without covering a delegated action.
///
/// ### Delegate to a named agent <a href="https://github.com/TrustBound/dream_access/blob/1.0.0/test/snippets/paths.gleam"><img align="right" alt="Tested snippet" src="https://img.shields.io/badge/%F0%9F%A7%AA_tested-snippet-lightgreen.svg?style=flat-square"></a>
///
/// ```gleam
/// import dream_access.{
///   type Verdict, Action, Actor, ForPerson, Principal, allow, authorize_action,
///   create_any_agent_matcher, directly, permission, role, rules, through,
/// }
/// import gleam/option.{None}
///
/// pub fn paths() -> Verdict {
///   let member = role("member")
///   let policy =
///     rules()
///     |> allow(directly(member), to: permission("read"))
///     |> allow(through(member, "indexer"), to: permission("read"))
///     |> allow(member, to: permission("list"))
///     |> allow(create_any_agent_matcher(member), to: permission("list"))
///   let person = Principal("sam", "studio", ["member"])
///   let actor = Actor(ForPerson(person), ["indexer"])
///   authorize_action(policy, actor, Action("read", "studio", None))
///   // -> Allow
/// }
/// ```
pub fn directly(person: Matcher) -> Matcher {
  Directly(person)
}

/// Select a person acting through a particular agent.
///
/// ### Delegate to a named agent <a href="https://github.com/TrustBound/dream_access/blob/1.0.0/test/snippets/paths.gleam"><img align="right" alt="Tested snippet" src="https://img.shields.io/badge/%F0%9F%A7%AA_tested-snippet-lightgreen.svg?style=flat-square"></a>
///
/// ```gleam
/// import dream_access.{
///   type Verdict, Action, Actor, ForPerson, Principal, allow, authorize_action,
///   create_any_agent_matcher, directly, permission, role, rules, through,
/// }
/// import gleam/option.{None}
///
/// pub fn paths() -> Verdict {
///   let member = role("member")
///   let policy =
///     rules()
///     |> allow(directly(member), to: permission("read"))
///     |> allow(through(member, "indexer"), to: permission("read"))
///     |> allow(member, to: permission("list"))
///     |> allow(create_any_agent_matcher(member), to: permission("list"))
///   let person = Principal("sam", "studio", ["member"])
///   let actor = Actor(ForPerson(person), ["indexer"])
///   authorize_action(policy, actor, Action("read", "studio", None))
///   // -> Allow
/// }
/// ```
pub fn through(person: Matcher, agent: String) -> Matcher {
  Through(person, agent)
}

/// Select a person acting through any agent. The person's own permission still applies.
///
/// ### Delegate to a named agent <a href="https://github.com/TrustBound/dream_access/blob/1.0.0/test/snippets/paths.gleam"><img align="right" alt="Tested snippet" src="https://img.shields.io/badge/%F0%9F%A7%AA_tested-snippet-lightgreen.svg?style=flat-square"></a>
///
/// ```gleam
/// import dream_access.{
///   type Verdict, Action, Actor, ForPerson, Principal, allow, authorize_action,
///   create_any_agent_matcher, directly, permission, role, rules, through,
/// }
/// import gleam/option.{None}
///
/// pub fn paths() -> Verdict {
///   let member = role("member")
///   let policy =
///     rules()
///     |> allow(directly(member), to: permission("read"))
///     |> allow(through(member, "indexer"), to: permission("read"))
///     |> allow(member, to: permission("list"))
///     |> allow(create_any_agent_matcher(member), to: permission("list"))
///   let person = Principal("sam", "studio", ["member"])
///   let actor = Actor(ForPerson(person), ["indexer"])
///   authorize_action(policy, actor, Action("read", "studio", None))
///   // -> Allow
/// }
/// ```
pub fn create_any_agent_matcher(person: Matcher) -> Matcher {
  ThroughAny(person)
}

/// Select only this agent operating under its own authority.
///
/// ### Authorize an independent agent <a href="https://github.com/TrustBound/dream_access/blob/1.0.0/test/snippets/self.gleam"><img align="right" alt="Tested snippet" src="https://img.shields.io/badge/%F0%9F%A7%AA_tested-snippet-lightgreen.svg?style=flat-square"></a>
///
/// ```gleam
/// import dream_access.{
///   type Verdict, Action, Actor, AsItself, Principal, allow, authorize_action,
///   itself, permission, rules,
/// }
/// import gleam/option.{None}
///
/// pub fn self() -> Verdict {
///   let policy = rules() |> allow(itself("indexer"), to: permission("list"))
///   let sponsor = Principal("sam", "studio", [])
///   let actor = Actor(AsItself("indexer", "studio", [sponsor]), [])
///   authorize_action(policy, actor, Action("list", "studio", None))
///   // -> Allow
/// }
/// ```
pub fn itself(agent: String) -> Matcher {
  Itself(agent)
}

/// Select an operation using a typed value supplied by the consumer.
///
/// ### Check an operation <a href="https://github.com/TrustBound/dream_access/blob/1.0.0/test/snippets/basic.gleam"><img align="right" alt="Tested snippet" src="https://img.shields.io/badge/%F0%9F%A7%AA_tested-snippet-lightgreen.svg?style=flat-square"></a>
///
/// ```gleam
/// import dream_access.{
///   type Verdict, Action, Actor, ForPerson, Principal, allow, anyone,
///   authorize_action, deny, permission, role, rules,
/// }
/// import gleam/option.{None}
///
/// type Operation {
///   Read
/// }
///
/// pub fn basic() -> Verdict {
///   let policy =
///     rules()
///     |> allow(anyone(), to: permission(Read))
///     |> deny(role("guest"), to: permission(Read))
///   let person = Principal("sam", "studio", ["guest"])
///   authorize_action(
///     policy,
///     Actor(ForPerson(person), []),
///     Action(Read, "studio", None),
///   )
///   // -> Deny("An explicit deny rule applies.")
/// }
/// ```
pub fn permission(operation: operation) -> Permission(operation) {
  Permission(operation, [])
}

/// Add a required predicate. A later condition preserves every earlier condition.
///
/// ### Check the owner and current facts <a href="https://github.com/TrustBound/dream_access/blob/1.0.0/test/snippets/condition.gleam"><img align="right" alt="Tested snippet" src="https://img.shields.io/badge/%F0%9F%A7%AA_tested-snippet-lightgreen.svg?style=flat-square"></a>
///
/// ```gleam
/// import dream_access.{
///   type Action, type Actor, type Verdict, Action, Actor, ForPerson, Principal,
///   allow, authorize_action, owner, permission, rules, when,
/// }
/// import gleam/option.{Some}
///
/// pub fn condition() -> Verdict {
///   let policy =
///     rules() |> allow(owner(), to: when(permission("edit"), is_personal))
///   let actor = Actor(ForPerson(Principal("sam", "studio", [])), [])
///   authorize_action(policy, actor, Action("edit", "studio", Some("sam")))
///   // -> Allow
/// }
///
/// fn is_personal(actor: Actor, action: Action(String)) -> Bool {
///   actor.through == [] && action.organization == "studio"
/// }
/// ```
pub fn when(
  permission: Permission(operation),
  condition: fn(Actor, Action(operation)) -> Bool,
) -> Permission(operation) {
  Permission(..permission, conditions: [condition, ..permission.conditions])
}

/// Permit a matching operation subject to all denials.
///
/// ### Check an operation <a href="https://github.com/TrustBound/dream_access/blob/1.0.0/test/snippets/basic.gleam"><img align="right" alt="Tested snippet" src="https://img.shields.io/badge/%F0%9F%A7%AA_tested-snippet-lightgreen.svg?style=flat-square"></a>
///
/// ```gleam
/// import dream_access.{
///   type Verdict, Action, Actor, ForPerson, Principal, allow, anyone,
///   authorize_action, deny, permission, role, rules,
/// }
/// import gleam/option.{None}
///
/// type Operation {
///   Read
/// }
///
/// pub fn basic() -> Verdict {
///   let policy =
///     rules()
///     |> allow(anyone(), to: permission(Read))
///     |> deny(role("guest"), to: permission(Read))
///   let person = Principal("sam", "studio", ["guest"])
///   authorize_action(
///     policy,
///     Actor(ForPerson(person), []),
///     Action(Read, "studio", None),
///   )
///   // -> Deny("An explicit deny rule applies.")
/// }
/// ```
pub fn allow(
  rules: Rules(operation),
  who: Matcher,
  to permission: Permission(operation),
) -> Rules(operation) {
  Rules([Entry(who, permission, Permit), ..rules.entries])
}

/// Refuse a matching operation regardless of rule order.
///
/// ### Check an operation <a href="https://github.com/TrustBound/dream_access/blob/1.0.0/test/snippets/basic.gleam"><img align="right" alt="Tested snippet" src="https://img.shields.io/badge/%F0%9F%A7%AA_tested-snippet-lightgreen.svg?style=flat-square"></a>
///
/// ```gleam
/// import dream_access.{
///   type Verdict, Action, Actor, ForPerson, Principal, allow, anyone,
///   authorize_action, deny, permission, role, rules,
/// }
/// import gleam/option.{None}
///
/// type Operation {
///   Read
/// }
///
/// pub fn basic() -> Verdict {
///   let policy =
///     rules()
///     |> allow(anyone(), to: permission(Read))
///     |> deny(role("guest"), to: permission(Read))
///   let person = Principal("sam", "studio", ["guest"])
///   authorize_action(
///     policy,
///     Actor(ForPerson(person), []),
///     Action(Read, "studio", None),
///   )
///   // -> Deny("An explicit deny rule applies.")
/// }
/// ```
pub fn deny(
  rules: Rules(operation),
  who: Matcher,
  to permission: Permission(operation),
) -> Rules(operation) {
  Rules([Entry(who, permission, Refuse), ..rules.entries])
}

/// Check the current authority and every delegation against the same rule set.
/// A person must hold the permission before an agent can exercise it.
///
/// ### Check an operation <a href="https://github.com/TrustBound/dream_access/blob/1.0.0/test/snippets/basic.gleam"><img align="right" alt="Tested snippet" src="https://img.shields.io/badge/%F0%9F%A7%AA_tested-snippet-lightgreen.svg?style=flat-square"></a>
///
/// ```gleam
/// import dream_access.{
///   type Verdict, Action, Actor, ForPerson, Principal, allow, anyone,
///   authorize_action, deny, permission, role, rules,
/// }
/// import gleam/option.{None}
///
/// type Operation {
///   Read
/// }
///
/// pub fn basic() -> Verdict {
///   let policy =
///     rules()
///     |> allow(anyone(), to: permission(Read))
///     |> deny(role("guest"), to: permission(Read))
///   let person = Principal("sam", "studio", ["guest"])
///   authorize_action(
///     policy,
///     Actor(ForPerson(person), []),
///     Action(Read, "studio", None),
///   )
///   // -> Deny("An explicit deny rule applies.")
/// }
/// ```
pub fn authorize_action(
  rules: Rules(operation),
  actor: Actor,
  action: Action(operation),
) -> Verdict {
  case is_scoped(actor, action.organization) {
    False -> Deny("Supply current authority for this organization.")
    True -> authorize_path(rules, actor, action)
  }
}

fn is_scoped(actor: Actor, organization: String) -> Bool {
  case actor.authority, actor.through {
    ForPerson(person), _ -> person.organization == organization
    StandingInFor(_, _), [] -> False
    StandingInFor(person, _), _ -> person.organization == organization
    AsItself(_, _, []), _ -> False
    AsItself(_, name, sponsors), _ -> is_sponsored(name, sponsors, organization)
  }
}

fn is_sponsored(
  name: String,
  sponsors: List(Principal),
  organization: String,
) -> Bool {
  name == organization && all(sponsors, is_member(_, organization))
}

fn is_member(person: Principal, organization: String) -> Bool {
  person.organization == organization
}

fn authorize_path(
  rules: Rules(operation),
  actor: Actor,
  action: Action(operation),
) -> Verdict {
  case actor.authority, actor.through {
    AsItself(_, _, _), _ -> authorize_one(rules, actor, action)
    _, [] -> authorize_one(rules, actor, action)
    ForPerson(person), _ -> authorize_delegation(rules, actor, person, action)
    StandingInFor(person, _), _ ->
      authorize_delegation(rules, actor, person, action)
  }
}

fn authorize_delegation(
  rules: Rules(operation),
  actor: Actor,
  person: Principal,
  action: Action(operation),
) -> Verdict {
  let direct = authorize_one(rules, Actor(ForPerson(person), []), action)
  authorize_links(
    actor.through,
    Actor(actor.authority, []),
    direct,
    rules,
    action,
  )
}

fn authorize_links(
  remaining: List(String),
  previous: Actor,
  decision: Verdict,
  rules: Rules(operation),
  action: Action(operation),
) -> Verdict {
  case decision, remaining {
    Deny(_), _ -> decision
    Allow, [] -> Allow
    Allow, [name, ..rest] ->
      authorize_link(
        Actor(previous.authority, append(previous.through, [name])),
        rest,
        rules,
        action,
      )
  }
}

fn authorize_link(
  current: Actor,
  rest: List(String),
  rules: Rules(operation),
  action: Action(operation),
) -> Verdict {
  let decision = authorize_one(rules, current, action)
  authorize_links(rest, current, decision, rules, action)
}

fn authorize_one(
  rules: Rules(operation),
  actor: Actor,
  action: Action(operation),
) -> Verdict {
  let check = fold(rules.entries, Check(actor, action, Unmatched), apply_entry)
  finding_to_verdict(check.result, actor.through)
}

fn finding_to_verdict(result: Finding, path: List(String)) -> Verdict {
  case result, path {
    Refused, _ -> Deny("An explicit deny rule applies.")
    Permitted, _ -> Allow
    Unmatched, [] -> Deny("Add an allow rule for this authority and operation.")
    Unmatched, _ ->
      Deny("Add an allow rule with through for this agent and operation.")
  }
}

fn apply_entry(
  check: Check(operation),
  entry: Entry(operation),
) -> Check(operation) {
  case match_entry(check, entry) {
    False -> check
    True -> Check(..check, result: apply_effect(check.result, entry.effect))
  }
}

fn apply_effect(previous: Finding, effect: Effect) -> Finding {
  case previous, effect {
    Refused, _ -> Refused
    _, Refuse -> Refused
    _, Permit -> Permitted
  }
}

fn match_entry(check: Check(operation), entry: Entry(operation)) -> Bool {
  entry.permission.operation == check.action.operation
  && match_request(check, entry)
}

fn match_request(check: Check(operation), entry: Entry(operation)) -> Bool {
  match_actor(entry.matcher, check.actor, check.action.owner)
  && all(entry.permission.conditions, match_condition(_, check))
}

fn match_condition(
  condition: fn(Actor, Action(operation)) -> Bool,
  check: Check(operation),
) -> Bool {
  condition(check.actor, check.action)
}

fn match_actor(matcher: Matcher, actor: Actor, owner: Option(String)) -> Bool {
  case actor.authority {
    AsItself(agent, _, _) -> matcher == Itself(agent)
    ForPerson(person) -> match_path(matcher, person, owner, actor.through)
    StandingInFor(person, _) ->
      match_path(matcher, person, owner, actor.through)
  }
}

fn match_path(
  matcher: Matcher,
  person: Principal,
  owner: Option(String),
  path: List(String),
) -> Bool {
  case matcher, path {
    Directly(subject), [] -> match_person(subject, person, owner)
    Through(subject, name), [_, ..] ->
      match_agent(subject, name, person, owner, path)
    ThroughAny(subject), [_, ..] -> match_person(subject, person, owner)
    _, [] -> match_person(matcher, person, owner)
    _, _ -> False
  }
}

fn match_agent(
  matcher: Matcher,
  agent: String,
  person: Principal,
  owner: Option(String),
  path: List(String),
) -> Bool {
  last(path) == Ok(agent) && match_person(matcher, person, owner)
}

fn match_person(
  matcher: Matcher,
  person: Principal,
  owner: Option(String),
) -> Bool {
  case matcher {
    Anyone -> True
    Role(name) -> contains(person.roles, name)
    Owner -> owner == Some(person.id)
    _ -> False
  }
}
