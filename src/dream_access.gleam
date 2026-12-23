//// Pure authorization for a typed operation in one organization.
//// Supply current identities, grants and ownership from a trusted source.
//// A verdict authorizes no later write without a fresh check.

import gleam/option.{type Option}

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

type Entry(operation) {
  Entry(matcher: Matcher, permission: Permission(operation), effect: Effect)
}

type Effect {
  Permit
  Refuse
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
