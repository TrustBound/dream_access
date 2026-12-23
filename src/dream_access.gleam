//// Pure authorization for a typed operation in one organization.
//// Supply current identities, grants and ownership from a trusted source.
//// A verdict authorizes no later write without a fresh check.

import gleam/list.{all, any, append, contains, fold, last}
import gleam/option.{type Option, None, Some}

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

/// A stable identifier and version of a policy implemented by the harness.
pub type ReviewPolicyRef {
  /// Both fields must match a registration before the harness can apply it.
  ReviewPolicyRef(id: String, version: String)
}

/// Review requirements are data. The application chooses how to collect answers.
pub type Approval {
  /// Recheck the answering actor against the given matcher.
  AnsweredBy(matcher: Matcher)
  /// Resolve this exact application policy.
  ByPolicy(policy: ReviewPolicyRef)
  /// Preserve both outstanding bindings. The harness defines their composition.
  Outstanding(first: Approval, second: Approval)
}

/// A typed operation with optional conditions evaluated on the current facts.
pub opaque type Permission(operation) {
  Permission(
    operation: operation,
    conditions: List(fn(Actor, Action(operation)) -> Bool),
    approval: Option(Approval),
  )
}

/// How to handle a delegation without an applicable agent rule.
pub type AgentDefault {
  /// Require explicit permission for each agent.
  NeedsRule
  /// A person can delegate their ordinary permissions.
  Inherits
  /// The caller must obtain review from the supplied matcher.
  AsksFirst(approver: Matcher)
}

/// A set of rules scoped by the caller to one organization.
pub opaque type Rules(operation) {
  Rules(entries: List(Entry(operation)), agent_default: AgentDefault)
}

/// Permission, pending review or a safe explanation for the caller.
pub type Verdict {
  /// The request matches and no refusal applies.
  Allow
  /// The caller must resolve review before performing the action.
  Ask(approval: Approval)
  /// A refusal never includes an identifier, role or resource value.
  Deny(reason: String)
}

/// Whether an operation can be evaluated before loading individual rows.
pub type QuerySupport {
  /// The store can apply the operation's rules as a predicate.
  Queryable
  /// An item condition or review requires an individual check.
  RequiresItem(reason: String)
}

/// The operation's scope in the actor's current organization.
/// Every selected row must also satisfy its own audience check.
pub type Access {
  /// The store must return no rows.
  NoAccess(reason: String)
  /// Only items owned by this person can match.
  OwnAccess(organization: String, owner: String)
  /// Any item whose audience admits this actor can match.
  FullAccess(organization: String, roles: List(String))
}

/// A reader's own identity, path and grant remain available to the store.
/// In both cases, apply this reader's membership to each item's audience.
pub type ReaderAccess {
  /// Apply the audience predicate without an extra ownership condition.
  AllRows(actor: Actor)
  /// Require the reader to own the item as well as meet its audience.
  OwnedRows(actor: Actor)
}

/// A store evaluates all readers in a single query before ranking or paging.
pub type AudienceAccess {
  /// A missing or unauthorized reader prevents the shared read.
  NoAudience(reason: String)
  /// Require a match for the accountable actor and every other reader.
  SharedAccess(accountable: ReaderAccess, readers: List(ReaderAccess))
}

type Entry(operation) {
  Entry(matcher: Matcher, permission: Permission(operation), effect: Effect)
}

type Effect {
  Permit
  Refuse
}

type Check(operation) {
  Check(actor: Actor, action: Action(operation), result: Option(Verdict))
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
  Rules([], NeedsRule)
}

/// Set the policy for an unnamed agent. Explicit decisions keep precedence.
/// The principal must qualify even when the policy requests review.
///
/// ### Choose review for an unnamed agent <a href="https://github.com/TrustBound/dream_access/blob/1.0.0/test/snippets/delegation.gleam"><img align="right" alt="Tested snippet" src="https://img.shields.io/badge/%F0%9F%A7%AA_tested-snippet-lightgreen.svg?style=flat-square"></a>
///
/// ```gleam
/// import dream_access.{
///   type Verdict, Action, Actor, AsksFirst, ForPerson, Principal, allow,
///   authorize_action, permission, role, rules, set_agent_default,
/// }
/// import gleam/option.{None}
///
/// pub fn delegation() -> Verdict {
///   let policy =
///     rules()
///     |> set_agent_default(AsksFirst(role("reviewer")))
///     |> allow(role("member"), to: permission("read"))
///   let person = Principal("sam", "studio", ["member"])
///   let actor = Actor(ForPerson(person), ["assistant"])
///   authorize_action(policy, actor, Action("read", "studio", None))
///   // -> Ask(AnsweredBy(role("reviewer")))
/// }
/// ```
pub fn set_agent_default(
  rules: Rules(operation),
  mode: AgentDefault,
) -> Rules(operation) {
  Rules(..rules, agent_default: mode)
}

/// Read the mode to retain it when rebuilding the organization's rules.
///
/// ### Keep the mode when rebuilding rules <a href="https://github.com/TrustBound/dream_access/blob/1.0.0/test/snippets/reload.gleam"><img align="right" alt="Tested snippet" src="https://img.shields.io/badge/%F0%9F%A7%AA_tested-snippet-lightgreen.svg?style=flat-square"></a>
///
/// ```gleam
/// import dream_access.{
///   type Rules, Inherits, allow, get_agent_default, permission, role, rules,
///   set_agent_default,
/// }
///
/// pub fn reload() -> Rules(String) {
///   let current = rules() |> set_agent_default(Inherits)
///   rules()
///   |> set_agent_default(get_agent_default(current))
///   |> allow(role("member"), to: permission("read"))
/// }
/// ```
pub fn get_agent_default(rules: Rules(operation)) -> AgentDefault {
  rules.agent_default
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
  Permission(operation, [], None)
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

/// Describe a reviewer using a reusable matcher.
///
/// ### Request a reviewer without starting a queue <a href="https://github.com/TrustBound/dream_access/blob/1.0.0/test/snippets/review.gleam"><img align="right" alt="Tested snippet" src="https://img.shields.io/badge/%F0%9F%A7%AA_tested-snippet-lightgreen.svg?style=flat-square"></a>
///
/// ```gleam
/// import dream_access.{
///   type Verdict, Action, Actor, ForPerson, Principal, add_approval, allow, anyone,
///   ask, authorize_action, permission, role, rules,
/// }
/// import gleam/option.{None}
///
/// pub fn review() -> Verdict {
///   let approval = ask(answered_by: role("reviewer"))
///   let policy =
///     rules() |> allow(anyone(), to: add_approval(permission("edit"), approval))
///   let actor = Actor(ForPerson(Principal("sam", "studio", [])), [])
///   authorize_action(policy, actor, Action("edit", "studio", None))
///   // -> Ask(approval)
/// }
/// ```
pub fn ask(answered_by reviewer: Matcher) -> Approval {
  AnsweredBy(reviewer)
}

/// Reference application code by stable identity and version.
///
/// ### Bind a specific application policy version <a href="https://github.com/TrustBound/dream_access/blob/1.0.0/test/snippets/policy.gleam"><img align="right" alt="Tested snippet" src="https://img.shields.io/badge/%F0%9F%A7%AA_tested-snippet-lightgreen.svg?style=flat-square"></a>
///
/// ```gleam
/// import dream_access.{type Approval, ReviewPolicyRef, create_review_requirement}
///
/// pub fn policy() -> Approval {
///   create_review_requirement(policy: ReviewPolicyRef("editorial", "v2"))
///   // -> ByPolicy(ReviewPolicyRef("editorial", "v2"))
/// }
/// ```
pub fn create_review_requirement(
  policy reference: ReviewPolicyRef,
) -> Approval {
  ByPolicy(reference)
}

/// Attach a review to a permission while preserving earlier requirements.
///
/// ### Request a reviewer without starting a queue <a href="https://github.com/TrustBound/dream_access/blob/1.0.0/test/snippets/review.gleam"><img align="right" alt="Tested snippet" src="https://img.shields.io/badge/%F0%9F%A7%AA_tested-snippet-lightgreen.svg?style=flat-square"></a>
///
/// ```gleam
/// import dream_access.{
///   type Verdict, Action, Actor, ForPerson, Principal, add_approval, allow, anyone,
///   ask, authorize_action, permission, role, rules,
/// }
/// import gleam/option.{None}
///
/// pub fn review() -> Verdict {
///   let approval = ask(answered_by: role("reviewer"))
///   let policy =
///     rules() |> allow(anyone(), to: add_approval(permission("edit"), approval))
///   let actor = Actor(ForPerson(Principal("sam", "studio", [])), [])
///   authorize_action(policy, actor, Action("edit", "studio", None))
///   // -> Ask(approval)
/// }
/// ```
pub fn add_approval(
  permission: Permission(operation),
  approval: Approval,
) -> Permission(operation) {
  let required = add_requirement(permission.approval, approval)
  Permission(..permission, approval: Some(required))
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
  Rules(..rules, entries: [Entry(who, permission, Permit), ..rules.entries])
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
  Rules(..rules, entries: [Entry(who, permission, Refuse), ..rules.entries])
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

/// Check an operation at rule loading time without evaluating callbacks.
/// Use authorize_action on an individual item when review or data is needed.
///
/// ### Validate a many-row operation <a href="https://github.com/TrustBound/dream_access/blob/1.0.0/test/snippets/queryable.gleam"><img align="right" alt="Tested snippet" src="https://img.shields.io/badge/%F0%9F%A7%AA_tested-snippet-lightgreen.svg?style=flat-square"></a>
///
/// ```gleam
/// import dream_access.{
///   type QuerySupport, add_approval, allow, anyone, ask, permission, role, rules,
///   validate_access,
/// }
///
/// pub fn queryable() -> QuerySupport {
///   let check = ask(answered_by: role("reviewer"))
///   let policy =
///     rules() |> allow(anyone(), to: add_approval(permission("edit"), check))
///   validate_access(policy, "edit")
/// }
/// ```
pub fn validate_access(
  rules: Rules(operation),
  operation: operation,
) -> QuerySupport {
  case any(rules.entries, has_item_requirement(_, operation)) {
    True ->
      RequiresItem("Use authorize_action for rules with conditions or review.")
    False -> Queryable
  }
}

/// Determine the row scope for a single current actor. The store also
/// checks each item's audience, including for owner-only access.
///
/// ### Scope rows to the current owner <a href="https://github.com/TrustBound/dream_access/blob/1.0.0/test/snippets/scope.gleam"><img align="right" alt="Tested snippet" src="https://img.shields.io/badge/%F0%9F%A7%AA_tested-snippet-lightgreen.svg?style=flat-square"></a>
///
/// ```gleam
/// import dream_access.{
///   type Access, Actor, ForPerson, Principal, allow, authorize_access, owner,
///   permission, rules,
/// }
///
/// pub fn scope() -> Access {
///   let policy = rules() |> allow(owner(), to: permission("read"))
///   let person = Principal("kim", "studio", ["editor"])
///   authorize_access(policy, Actor(ForPerson(person), []), "read")
///   // -> OwnAccess("studio", "kim")
/// }
/// ```
pub fn authorize_access(
  rules: Rules(operation),
  actor: Actor,
  operation: operation,
) -> Access {
  case validate_access(rules, operation) {
    RequiresItem(reason) -> NoAccess(reason)
    Queryable -> authorize_rows(rules, actor, operation)
  }
}

fn has_item_requirement(entry: Entry(operation), operation: operation) -> Bool {
  case entry.permission {
    Permission(_, [], None) -> False
    Permission(candidate, _, _) -> candidate == operation
  }
}

fn authorize_rows(
  rules: Rules(operation),
  actor: Actor,
  operation: operation,
) -> Access {
  case actor.authority {
    ForPerson(person) | StandingInFor(person, _) ->
      authorize_person_rows(rules, actor, person, operation)
    AsItself(_, organization, _) ->
      authorize_self_rows(rules, actor, organization, operation)
  }
}

// Once conditions are excluded, ownership is the only row-dependent
// matcher. Evaluate both partitions through the normal delegation checks.
fn authorize_person_rows(
  rules: Rules(operation),
  actor: Actor,
  person: Principal,
  operation: operation,
) -> Access {
  let other = Action(operation, person.organization, None)
  let own = Action(..other, owner: Some(person.id))
  let owned = authorize_action(rules, actor, own)
  let remaining = authorize_action(rules, actor, other)
  apply_scope(owned, remaining, person)
}

fn apply_scope(
  owned: Verdict,
  remaining: Verdict,
  person: Principal,
) -> Access {
  case owned, remaining {
    Deny(reason), _ -> NoAccess(reason)
    Ask(_), _ ->
      NoAccess("Resolve review for this actor with authorize_action.")
    Allow, Allow -> FullAccess(person.organization, person.roles)
    Allow, _ -> OwnAccess(person.organization, person.id)
  }
}

fn authorize_self_rows(
  rules: Rules(operation),
  actor: Actor,
  organization: String,
  operation: operation,
) -> Access {
  let action = Action(operation, organization, None)
  case authorize_action(rules, actor, action) {
    Allow -> FullAccess(organization, [])
    _ -> NoAccess("Supply a current, explicitly permitted agent identity.")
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
    _, [] -> decision
    _, [name, ..rest] ->
      authorize_link(
        Actor(previous.authority, append(previous.through, [name])),
        rest,
        decision,
        rules,
        action,
      )
  }
}

fn authorize_link(
  current: Actor,
  rest: List(String),
  previous: Verdict,
  rules: Rules(operation),
  action: Action(operation),
) -> Verdict {
  let decision = authorize_agent(rules, current, action, previous)
  authorize_links(
    rest,
    current,
    apply_verdict(previous, decision),
    rules,
    action,
  )
}

// Only a delegated person reaches this point, after checking the principal.
// An agent acting as itself never falls back to its sponsors.
fn authorize_agent(
  rules: Rules(operation),
  actor: Actor,
  action: Action(operation),
  previous: Verdict,
) -> Verdict {
  let check = fold(rules.entries, Check(actor, action, None), apply_entry)
  case check.result {
    Some(verdict) -> apply_restrictions(rules.entries, check, previous, verdict)
    None -> authorize_fallback(rules, check, previous)
  }
}

// Explicit grants cannot remove a denial or review that depends on the
// actual agent path. Direct-only personal grants need no fallback here.
fn apply_restrictions(
  entries: List(Entry(operation)),
  check: Check(operation),
  previous: Verdict,
  explicit: Verdict,
) -> Verdict {
  let personal = fold(entries, Check(..check, result: None), apply_personal)
  case personal.result {
    None -> explicit
    Some(result) ->
      apply_verdict(explicit, omit_repeated_review(result, previous))
  }
}

fn authorize_fallback(
  rules: Rules(operation),
  check: Check(operation),
  previous: Verdict,
) -> Verdict {
  case rules.agent_default {
    NeedsRule -> get_verdict(None, check.actor.through)
    mode -> authorize_unnamed(rules.entries, check, mode, previous)
  }
}

fn authorize_unnamed(
  entries: List(Entry(operation)),
  check: Check(operation),
  mode: AgentDefault,
  previous: Verdict,
) -> Verdict {
  // A named grant that failed its subject or condition cannot be replaced
  // by a broader default. A denial still only applies when it matches.
  case any(entries, has_agent_permission(_, check)) {
    True -> get_verdict(None, check.actor.through)
    False -> apply_mode(mode, fold(entries, check, apply_personal), previous)
  }
}

fn has_agent_permission(
  entry: Entry(operation),
  check: Check(operation),
) -> Bool {
  case entry.effect, entry.matcher {
    Permit, Through(_, name) ->
      entry.permission.operation == check.action.operation
      && last(check.actor.through) == Ok(name)
    Permit, ThroughAny(_) -> match_scope(check, entry)
    _, _ -> False
  }
}

fn match_scope(check: Check(operation), entry: Entry(operation)) -> Bool {
  entry.permission.operation == check.action.operation
  && match_actor(entry.matcher, check.actor, check.action.owner)
}

// Only plain personal rules can be inherited. Match the person, but pass
// the actual path to each condition so a delegated request cannot bypass it.
fn apply_personal(
  check: Check(operation),
  entry: Entry(operation),
) -> Check(operation) {
  case entry.matcher {
    Anyone | Owner | Role(_) ->
      apply_entry(check, Entry(..entry, matcher: ThroughAny(entry.matcher)))
    _ -> check
  }
}

fn apply_mode(
  mode: AgentDefault,
  check: Check(operation),
  previous: Verdict,
) -> Verdict {
  case check.result, mode {
    None, _ -> get_verdict(None, check.actor.through)
    Some(Deny(reason)), _ -> Deny(reason)
    Some(personal), AsksFirst(reviewer) ->
      apply_verdict(
        omit_repeated_review(personal, previous),
        Ask(AnsweredBy(reviewer)),
      )
    Some(personal), _ -> omit_repeated_review(personal, previous)
  }
}

// The caller already carries the principal's review forward.
fn omit_repeated_review(personal: Verdict, previous: Verdict) -> Verdict {
  case personal == previous {
    True -> Allow
    False -> personal
  }
}

fn authorize_one(
  rules: Rules(operation),
  actor: Actor,
  action: Action(operation),
) -> Verdict {
  let check = fold(rules.entries, Check(actor, action, None), apply_entry)
  get_verdict(check.result, actor.through)
}

fn get_verdict(result: Option(Verdict), path: List(String)) -> Verdict {
  case result, path {
    Some(verdict), _ -> verdict
    None, [] -> Deny("Add an allow rule for this authority and operation.")
    None, _ ->
      Deny("Add an allow rule with through for this agent and operation.")
  }
}

fn apply_entry(
  check: Check(operation),
  entry: Entry(operation),
) -> Check(operation) {
  case match_scope(check, entry) {
    False -> check
    True -> apply_conditions(check, entry)
  }
}

fn apply_conditions(
  check: Check(operation),
  entry: Entry(operation),
) -> Check(operation) {
  case all(entry.permission.conditions, match_condition(_, check)) {
    False -> check
    True ->
      Check(..check, result: Some(apply_entry_verdict(check.result, entry)))
  }
}

fn add_requirement(previous: Option(Approval), next: Approval) -> Approval {
  case previous {
    None -> next
    Some(first) -> Outstanding(first, next)
  }
}

fn apply_entry_verdict(
  previous: Option(Verdict),
  entry: Entry(operation),
) -> Verdict {
  let current = effect_to_verdict(entry.effect, entry.permission.approval)
  case previous {
    None -> current
    Some(verdict) -> apply_verdict(current, verdict)
  }
}

fn effect_to_verdict(effect: Effect, approval: Option(Approval)) -> Verdict {
  case effect, approval {
    Refuse, _ -> Deny("An explicit deny rule applies.")
    Permit, Some(binding) -> Ask(binding)
    Permit, None -> Allow
  }
}

fn apply_verdict(first: Verdict, second: Verdict) -> Verdict {
  case first, second {
    Deny(_), _ -> first
    _, Deny(_) -> second
    Ask(left), Ask(right) -> Ask(Outstanding(left, right))
    Ask(_), Allow -> first
    Allow, _ -> second
  }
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
