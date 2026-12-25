//// Pure authorization for a typed operation in one organization.
//// Supply current identities, grants and ownership from a trusted source.
//// A verdict authorizes no later write without a fresh check.

import dream_errors.{type Error, Invalid}
import dream_uuid.{
  type ParseError, type Uuid, from_string, to_string as uuid_to_string,
}
import gleam/dict.{type Dict, get, has_key, insert, keys, new}
import gleam/dynamic.{type Dynamic}
import gleam/dynamic/decode.{
  type Decoder, at, dict, dynamic, list, one_of, optional, run, string as text,
}
import gleam/json.{
  type DecodeError, type Json, UnableToDecode, array, null, object, parse,
  preprocessed_array, string, to_string,
}
import gleam/list.{
  all, any, append, contains, index_fold, last, sort, try_fold, try_map,
}
import gleam/option.{type Option, None, Some}
import gleam/result.{map, map_error, try}
import gleam/set.{type Set}
import gleam/string.{compare}

/// A stable agent identity issued by the harness, independent of its name.
/// A reference conveys no permission or proof of registration.
pub opaque type AgentRef {
  /// Store the durable UUID, never a label, role or provider call ID.
  AgentRef(id: Uuid)
}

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
  AsItself(agent: AgentRef, organization: String, sponsors: List(Principal))
  /// A delegated person. The harness must validate the grant before each check.
  StandingInFor(Principal, grant: GrantId)
}

/// Keep the original authority separate from its delegation chain.
pub type Actor {
  /// Agent references appear outermost first. Direct action has an empty chain.
  Actor(authority: Authority, through: List(AgentRef))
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
  Through(Matcher, AgentRef)
  ThroughAny(Matcher)
  Itself(AgentRef)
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

/// Names supplied by the harness for one policy source. Each name must
/// continue to identify the same operation or entire matcher across loads.
pub opaque type RuleNames(operation) {
  /// Hold both directions so a save and a load use the same bindings.
  RuleNames(
    operations: Names(operation),
    matchers: Names(Matcher),
    policies: Set(ReviewPolicyRef),
  )
}

/// Which registration the harness needs to inspect.
pub type ReferenceKind {
  /// A typed action, including its resource identity.
  OperationName
  /// A subject, delegation path or reviewer.
  MatcherName
}

/// A saved rule cannot be trusted. Report the failure and refuse the load.
pub type RuleFault {
  /// The JSON syntax or a required field type was invalid.
  InvalidRuleJson(DecodeError)
  /// A field was missing or an unexpected restriction was present.
  InvalidRuleShape
  /// The stored action effect was unrecognized.
  UnknownEffect
  /// The stored delegation mode was unrecognized.
  UnknownMode
  /// An unsupported approval cannot be replaced by an ordinary allow.
  UnknownApproval
  /// A saved matcher was bound to a different agent, or lacks its identity.
  AgentBindingChanged
  /// A saved agent identity is not a UUID.
  InvalidAgentId(ParseError)
  /// This exact policy and version are missing from the current registry.
  UnregisteredPolicy(reference: ReviewPolicyRef)
  /// No registered value matches the stored name.
  UnknownReference(kind: ReferenceKind, name: String)
  /// The code contains an operation or matcher without a saved name.
  UnregisteredValue(kind: ReferenceKind)
  /// A name or value was registered twice.
  AmbiguousReference(kind: ReferenceKind)
  /// A function cannot travel in a saved rule.
  CodeOnlyCondition
}

type Names(value) {
  Names(
    kind: ReferenceKind,
    by_name: Dict(String, value),
    by_value: Dict(value, String),
  )
}

/// The decisive source in a snapshot of the rules. Keep the snapshot
/// identity alongside the record when persisting an authorization check.
pub type Basis {
  /// Position is zero-based in the saved entries, newest rule first.
  MatchedRule(position: Int, matcher: Matcher, through: List(AgentRef))
  /// The delegation mode added review for this link.
  DefaultReview(reviewer: Matcher, through: List(AgentRef))
  /// No rule allowed this path.
  Unmatched(through: List(AgentRef))
  /// The actor was outside the scope of the action.
  InvalidScope
  /// Both review requirements contribute to the final verdict.
  Combined(first: Basis, second: Basis)
}

/// Private evidence for a single check. The application owns its audit sink.
pub type AuditRecord(operation) {
  /// The actor includes the complete path even if an earlier link refused.
  AuditRecord(
    actor: Actor,
    action: Action(operation),
    verdict: Verdict,
    basis: Basis,
  )
}

type Decision {
  Decision(verdict: Verdict, basis: Basis)
}

type StoredMatcher {
  PlainMatcher(String)
  BoundMatcher(Dynamic)
}

type ReaderDenial {
  ReaderDenial(reason: String)
}

type Entry(operation) {
  Entry(matcher: Matcher, permission: Permission(operation), effect: Effect)
}

type Effect {
  Permit
  Refuse
}

type Check(operation) {
  Check(actor: Actor, action: Action(operation), result: Option(Decision))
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
///   authorize_action, create_agent_ref, permission, role, rules, set_agent_default,
/// }
/// import dream_uuid.{namespace_url}
/// import gleam/option.{None}
///
/// pub fn delegation() -> Verdict {
///   // A fixture for the stable UUID loaded by the harness.
///   let assistant = create_agent_ref(namespace_url)
///   let policy =
///     rules()
///     |> set_agent_default(AsksFirst(role("reviewer")))
///     |> allow(role("member"), to: permission("read"))
///   let person = Principal("sam", "studio", ["member"])
///   let actor = Actor(ForPerson(person), [assistant])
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
///   create_agent_ref, create_any_agent_matcher, directly, permission, role, rules,
///   through,
/// }
/// import dream_uuid.{namespace_url}
/// import gleam/option.{None}
///
/// pub fn paths() -> Verdict {
///   // A fixture for the stable UUID loaded by the harness.
///   let indexer = create_agent_ref(namespace_url)
///   let member = role("member")
///   let policy =
///     rules()
///     |> allow(directly(member), to: permission("read"))
///     |> allow(through(member, indexer), to: permission("read"))
///     |> allow(member, to: permission("list"))
///     |> allow(create_any_agent_matcher(member), to: permission("list"))
///   let person = Principal("sam", "studio", ["member"])
///   let actor = Actor(ForPerson(person), [indexer])
///   authorize_action(policy, actor, Action("read", "studio", None))
///   // -> Allow
/// }
/// ```
pub fn directly(person: Matcher) -> Matcher {
  Directly(person)
}

/// Select a person acting through a particular registered agent.
/// Use through(anyone(), key) for any otherwise eligible person. The caller
/// must still qualify for the operation and every agent in the path.
///
/// ### Allow eligible people through one agent <a href="https://github.com/TrustBound/dream_access/blob/1.0.0/test/snippets/explicit_delegation.gleam"><img align="right" alt="Tested snippet" src="https://img.shields.io/badge/%F0%9F%A7%AA_tested-snippet-lightgreen.svg?style=flat-square"></a>
///
/// ```gleam
/// import dream_access.{
///   type AgentRef, type Rules, allow, anyone, permission, role, rules, through,
/// }
///
/// pub fn explicit_delegation(
///   key: AgentRef,
///   operation: operation,
/// ) -> Rules(operation) {
///   rules()
///   |> allow(role("member"), to: permission(operation))
///   |> allow(through(anyone(), key), to: permission(operation))
/// }
/// ```
pub fn through(person: Matcher, agent: AgentRef) -> Matcher {
  Through(person, agent)
}

/// Select a person acting through any agent. The person's own permission still applies.
///
/// ### Delegate to a named agent <a href="https://github.com/TrustBound/dream_access/blob/1.0.0/test/snippets/paths.gleam"><img align="right" alt="Tested snippet" src="https://img.shields.io/badge/%F0%9F%A7%AA_tested-snippet-lightgreen.svg?style=flat-square"></a>
///
/// ```gleam
/// import dream_access.{
///   type Verdict, Action, Actor, ForPerson, Principal, allow, authorize_action,
///   create_agent_ref, create_any_agent_matcher, directly, permission, role, rules,
///   through,
/// }
/// import dream_uuid.{namespace_url}
/// import gleam/option.{None}
///
/// pub fn paths() -> Verdict {
///   // A fixture for the stable UUID loaded by the harness.
///   let indexer = create_agent_ref(namespace_url)
///   let member = role("member")
///   let policy =
///     rules()
///     |> allow(directly(member), to: permission("read"))
///     |> allow(through(member, indexer), to: permission("read"))
///     |> allow(member, to: permission("list"))
///     |> allow(create_any_agent_matcher(member), to: permission("list"))
///   let person = Principal("sam", "studio", ["member"])
///   let actor = Actor(ForPerson(person), [indexer])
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
///   create_agent_ref, itself, permission, rules,
/// }
/// import dream_uuid.{namespace_url}
/// import gleam/option.{None}
///
/// pub fn self() -> Verdict {
///   // A fixture for the stable UUID loaded by the harness.
///   let indexer = create_agent_ref(namespace_url)
///   let policy = rules() |> allow(itself(indexer), to: permission("list"))
///   let sponsor = Principal("sam", "studio", [])
///   let actor = Actor(AsItself(indexer, "studio", [sponsor]), [])
///   authorize_action(policy, actor, Action("list", "studio", None))
///   // -> Allow
/// }
/// ```
pub fn itself(agent: AgentRef) -> Matcher {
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

/// Add only the source rule entries, as if declared after the base entries.
/// Keep the receiving policy's agent mode. Rebuild from the original base
/// when registrations change. A denial or required review still applies.
///
/// ### Add verified entries to a base policy <a href="https://github.com/TrustBound/dream_access/blob/1.0.0/test/snippets/apply_saved_entries.gleam"><img align="right" alt="Tested snippet" src="https://img.shields.io/badge/%F0%9F%A7%AA_tested-snippet-lightgreen.svg?style=flat-square"></a>
///
/// ```gleam
/// import dream_access.{
///   type RuleFault, type RuleNames, type Rules, add_rule_entries,
///   deserialize_rules,
/// }
/// import dream_errors.{type Error}
/// import gleam/result.{try}
///
/// pub fn apply_saved_entries(
///   base: Rules(operation),
///   saved: String,
///   names: RuleNames(operation),
/// ) -> Result(Rules(operation), Error(RuleFault)) {
///   use local <- try(deserialize_rules(saved, using: names))
///   Ok(add_rule_entries(base, from: local))
/// }
/// ```
pub fn add_rule_entries(
  rules: Rules(operation),
  from source: Rules(operation),
) -> Rules(operation) {
  Rules(..rules, entries: append(source.entries, rules.entries))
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
  let decision = authorize_scoped(rules, actor, action)
  decision.verdict
}

/// Return the checked verdict with the rule evidence from the same evaluation.
/// Persist the record only in an authorized sink. No condition is replayed
/// to reconstruct the winning rule.
///
/// ### Retain the deciding rule <a href="https://github.com/TrustBound/dream_access/blob/1.0.0/test/snippets/audit.gleam"><img align="right" alt="Tested snippet" src="https://img.shields.io/badge/%F0%9F%A7%AA_tested-snippet-lightgreen.svg?style=flat-square"></a>
///
/// ```gleam
/// import dream_access.{
///   type AuditRecord, Action, Actor, ForPerson, Principal, allow,
///   authorize_with_audit, permission, role, rules,
/// }
/// import gleam/option.{None}
///
/// pub fn audit() -> AuditRecord(String) {
///   let policy = rules() |> allow(role("reviewer"), to: permission("read"))
///   let actor = Actor(ForPerson(Principal("lee", "lab", ["reviewer"])), [])
///   authorize_with_audit(policy, actor, Action("read", "lab", None))
/// }
/// ```
pub fn authorize_with_audit(
  rules: Rules(operation),
  actor: Actor,
  action: Action(operation),
) -> AuditRecord(operation) {
  let decision = authorize_scoped(rules, actor, action)
  AuditRecord(actor, action, decision.verdict, decision.basis)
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

/// Register comparable operations and whole matchers under stable names.
/// Include reviewer and delegation matchers. Keep the registry in trusted code.
///
/// ### Restore rules by registered name <a href="https://github.com/TrustBound/dream_access/blob/1.0.0/test/snippets/saved.gleam"><img align="right" alt="Tested snippet" src="https://img.shields.io/badge/%F0%9F%A7%AA_tested-snippet-lightgreen.svg?style=flat-square"></a>
///
/// ```gleam
/// import dream_access.{
///   type RuleFault, type Verdict, Action, Actor, ForPerson, Principal, allow,
///   authorize_action, create_rule_names, deserialize_rules, permission, role,
///   rules, serialize_rules,
/// }
/// import dream_errors.{type Error}
/// import gleam/option.{None}
/// import gleam/result.{try}
///
/// pub fn saved() -> Result(Verdict, Error(RuleFault)) {
///   let editor = role("editor")
///   use names <- try(
///     create_rule_names(operations: [#("read", "read")], matchers: [
///       #("editor", editor),
///     ]),
///   )
///   let policy = rules() |> allow(editor, to: permission("read"))
///   use encoded <- try(serialize_rules(policy, using: names))
///   use restored <- try(deserialize_rules(encoded, using: names))
///   let actor = Actor(ForPerson(Principal("lee", "lab", ["editor"])), [])
///   Ok(authorize_action(restored, actor, Action("read", "lab", None)))
/// }
/// ```
pub fn create_rule_names(
  operations operations: List(#(String, operation)),
  matchers matchers: List(#(String, Matcher)),
) -> Result(RuleNames(operation), Error(RuleFault)) {
  use actions <- try(
    build_names(operations, OperationName) |> map_error(rule_fault_to_error),
  )
  use subjects <- try(
    build_names(matchers, MatcherName) |> map_error(rule_fault_to_error),
  )
  Ok(RuleNames(actions, subjects, set.new()))
}

/// Encode a rule set and its delegation mode by registered name. A callback
/// must stay in code. Never omit a failed rule from the saved policy.
///
/// ### Restore rules by registered name <a href="https://github.com/TrustBound/dream_access/blob/1.0.0/test/snippets/saved.gleam"><img align="right" alt="Tested snippet" src="https://img.shields.io/badge/%F0%9F%A7%AA_tested-snippet-lightgreen.svg?style=flat-square"></a>
///
/// ```gleam
/// import dream_access.{
///   type RuleFault, type Verdict, Action, Actor, ForPerson, Principal, allow,
///   authorize_action, create_rule_names, deserialize_rules, permission, role,
///   rules, serialize_rules,
/// }
/// import dream_errors.{type Error}
/// import gleam/option.{None}
/// import gleam/result.{try}
///
/// pub fn saved() -> Result(Verdict, Error(RuleFault)) {
///   let editor = role("editor")
///   use names <- try(
///     create_rule_names(operations: [#("read", "read")], matchers: [
///       #("editor", editor),
///     ]),
///   )
///   let policy = rules() |> allow(editor, to: permission("read"))
///   use encoded <- try(serialize_rules(policy, using: names))
///   use restored <- try(deserialize_rules(encoded, using: names))
///   let actor = Actor(ForPerson(Principal("lee", "lab", ["editor"])), [])
///   Ok(authorize_action(restored, actor, Action("read", "lab", None)))
/// }
/// ```
pub fn serialize_rules(
  rules: Rules(operation),
  using names: RuleNames(operation),
) -> Result(String, Error(RuleFault)) {
  use mode <- try(
    mode_to_json(rules.agent_default, names) |> map_error(rule_fault_to_error),
  )
  use entries <- try(
    try_map(rules.entries, entry_to_json(_, names))
    |> map_error(rule_fault_to_error),
  )
  Ok(
    object([#("mode", mode), #("entries", preprocessed_array(entries))])
    |> to_string,
  )
}

/// Resolve all names against current registrations. A single error rejects
/// the entire policy. Refuse the request on failure and report the cause
/// privately. The harness authenticates the policy source and organization.
///
/// ### Restore rules by registered name <a href="https://github.com/TrustBound/dream_access/blob/1.0.0/test/snippets/saved.gleam"><img align="right" alt="Tested snippet" src="https://img.shields.io/badge/%F0%9F%A7%AA_tested-snippet-lightgreen.svg?style=flat-square"></a>
///
/// ```gleam
/// import dream_access.{
///   type RuleFault, type Verdict, Action, Actor, ForPerson, Principal, allow,
///   authorize_action, create_rule_names, deserialize_rules, permission, role,
///   rules, serialize_rules,
/// }
/// import dream_errors.{type Error}
/// import gleam/option.{None}
/// import gleam/result.{try}
///
/// pub fn saved() -> Result(Verdict, Error(RuleFault)) {
///   let editor = role("editor")
///   use names <- try(
///     create_rule_names(operations: [#("read", "read")], matchers: [
///       #("editor", editor),
///     ]),
///   )
///   let policy = rules() |> allow(editor, to: permission("read"))
///   use encoded <- try(serialize_rules(policy, using: names))
///   use restored <- try(deserialize_rules(encoded, using: names))
///   let actor = Actor(ForPerson(Principal("lee", "lab", ["editor"])), [])
///   Ok(authorize_action(restored, actor, Action("read", "lab", None)))
/// }
/// ```
pub fn deserialize_rules(
  input: String,
  using names: RuleNames(operation),
) -> Result(Rules(operation), Error(RuleFault)) {
  use data <- try(
    parse(input, dynamic)
    |> map_error(InvalidRuleJson)
    |> map_error(rule_fault_to_error),
  )
  parse_rules(data, names) |> map_error(rule_fault_to_error)
}

/// Compile the accountable actor and every reader into independent store
/// predicates for one operation. Pass None for each unresolved reader.
/// Resolve current memberships and grants in the harness. The store must
/// apply every predicate to the same row before ranking, paging or writing.
///
/// ### Compile the current audience <a href="https://github.com/TrustBound/dream_access/blob/1.0.0/test/snippets/audience.gleam"><img align="right" alt="Tested snippet" src="https://img.shields.io/badge/%F0%9F%A7%AA_tested-snippet-lightgreen.svg?style=flat-square"></a>
///
/// ```gleam
/// import dream_access.{
///   type AudienceAccess, Actor, ForPerson, Principal, allow, authorize_audience,
///   permission, role, rules,
/// }
/// import gleam/option.{Some}
///
/// pub fn audience() -> AudienceAccess {
///   let policy =
///     rules()
///     |> allow(role("support"), to: permission("read"))
///     |> allow(role("finance"), to: permission("read"))
///   let lee = Actor(ForPerson(Principal("lee", "lab", ["support"])), [])
///   let kim = Actor(ForPerson(Principal("kim", "lab", ["finance"])), [])
///   authorize_audience(policy, "read", by: lee, readers: [Some(kim)])
/// }
/// ```
pub fn authorize_audience(
  rules: Rules(operation),
  operation: operation,
  by accountable: Actor,
  readers readers: List(Option(Actor)),
) -> AudienceAccess {
  case validate_access(rules, operation) {
    RequiresItem(reason) -> NoAudience(reason)
    Queryable -> authorize_readers(rules, operation, accountable, readers)
  }
}

/// Register an exact review policy reference for saving and loading rules.
/// Each version must be registered separately. The harness implements the
/// review. A registered reference grants no permission by itself.
///
/// ### Load a versioned review requirement <a href="https://github.com/TrustBound/dream_access/blob/1.0.0/test/snippets/versions.gleam"><img align="right" alt="Tested snippet" src="https://img.shields.io/badge/%F0%9F%A7%AA_tested-snippet-lightgreen.svg?style=flat-square"></a>
///
/// ```gleam
/// import dream_access.{
///   type RuleFault, type Verdict, Action, Actor, ForPerson, Principal,
///   ReviewPolicyRef, add_approval, add_review_policy, allow, anyone,
///   authorize_action, create_review_requirement, create_rule_names,
///   deserialize_rules, permission, rules, serialize_rules,
/// }
/// import dream_errors.{type Error}
/// import gleam/option.{None}
/// import gleam/result.{try}
///
/// pub fn versions() -> Result(Verdict, Error(RuleFault)) {
///   let reference = ReviewPolicyRef("purchase", "spring")
///   use registry <- try(
///     create_rule_names(operations: [#("purchase", "purchase")], matchers: [
///       #("member", anyone()),
///     ]),
///   )
///   let names = registry |> add_review_policy(reference)
///   let review = create_review_requirement(policy: reference)
///   let policy =
///     rules()
///     |> allow(anyone(), to: permission("purchase") |> add_approval(review))
///   use saved <- try(serialize_rules(policy, using: names))
///   use restored <- try(deserialize_rules(saved, using: names))
///   let actor = Actor(ForPerson(Principal("lee", "lab", [])), [])
///   Ok(authorize_action(restored, actor, Action("purchase", "lab", None)))
/// }
/// ```
pub fn add_review_policy(
  names: RuleNames(operation),
  reference: ReviewPolicyRef,
) -> RuleNames(operation) {
  RuleNames(..names, policies: set.insert(names.policies, reference))
}

/// Wrap the durable ID supplied by the trusted registry. Reuse the stored
/// identity after a rename or restart. Resolve membership before acting.
///
/// ### Use a stable agent reference <a href="https://github.com/TrustBound/dream_access/blob/1.0.0/test/snippets/identity.gleam"><img align="right" alt="Tested snippet" src="https://img.shields.io/badge/%F0%9F%A7%AA_tested-snippet-lightgreen.svg?style=flat-square"></a>
///
/// ```gleam
/// import dream_access.{
///   type Matcher, anyone, create_agent_ref, get_agent_id, through,
/// }
/// import dream_uuid.{type Uuid}
///
/// pub fn identity(stored_id: Uuid) -> #(Matcher, Uuid) {
///   let support = create_agent_ref(stored_id)
///   #(through(anyone(), support), get_agent_id(support))
/// }
/// ```
pub fn create_agent_ref(id: Uuid) -> AgentRef {
  AgentRef(id)
}

/// Read the stable UUID for persistence or registration checks.
///
/// ### Use a stable agent reference <a href="https://github.com/TrustBound/dream_access/blob/1.0.0/test/snippets/identity.gleam"><img align="right" alt="Tested snippet" src="https://img.shields.io/badge/%F0%9F%A7%AA_tested-snippet-lightgreen.svg?style=flat-square"></a>
///
/// ```gleam
/// import dream_access.{
///   type Matcher, anyone, create_agent_ref, get_agent_id, through,
/// }
/// import dream_uuid.{type Uuid}
///
/// pub fn identity(stored_id: Uuid) -> #(Matcher, Uuid) {
///   let support = create_agent_ref(stored_id)
///   #(through(anyone(), support), get_agent_id(support))
/// }
/// ```
pub fn get_agent_id(reference: AgentRef) -> Uuid {
  reference.id
}

fn authorize_readers(
  rules: Rules(operation),
  operation: operation,
  accountable: Actor,
  readers: List(Option(Actor)),
) -> AudienceAccess {
  let scope = get_organization(accountable.authority)
  case authorize_reader(rules, operation, scope, Some(accountable)) {
    Error(denial) -> NoAudience(denial.reason)
    Ok(first) -> apply_readers(rules, operation, scope, first, readers)
  }
}

fn get_organization(authority: Authority) -> String {
  case authority {
    ForPerson(person) | StandingInFor(person, _) -> person.organization
    AsItself(_, organization, _) -> organization
  }
}

fn apply_readers(
  rules: Rules(operation),
  operation: operation,
  scope: String,
  first: ReaderAccess,
  readers: List(Option(Actor)),
) -> AudienceAccess {
  case try_map(readers, authorize_reader(rules, operation, scope, _)) {
    Error(denial) -> NoAudience(denial.reason)
    Ok(predicates) -> SharedAccess(first, predicates)
  }
}

fn authorize_reader(
  rules: Rules(operation),
  operation: operation,
  scope: String,
  member: Option(Actor),
) -> Result(ReaderAccess, ReaderDenial) {
  case member {
    None -> Error(ReaderDenial("Supply a current identity for every reader."))
    Some(actor) -> authorize_member(rules, operation, scope, actor)
  }
}

fn authorize_member(
  rules: Rules(operation),
  operation: operation,
  scope: String,
  actor: Actor,
) -> Result(ReaderAccess, ReaderDenial) {
  case get_organization(actor.authority) == scope {
    False ->
      Error(ReaderDenial("Every reader must belong to the same organization."))
    True -> access_to_reader(authorize_rows(rules, actor, operation), actor)
  }
}

fn access_to_reader(
  access: Access,
  actor: Actor,
) -> Result(ReaderAccess, ReaderDenial) {
  case access {
    NoAccess(reason) -> Error(ReaderDenial(reason))
    OwnAccess(_, _) -> Ok(OwnedRows(actor))
    FullAccess(_, _) -> Ok(AllRows(actor))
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

fn authorize_scoped(
  rules: Rules(operation),
  actor: Actor,
  action: Action(operation),
) -> Decision {
  case is_scoped(actor, action.organization) {
    False ->
      Decision(
        Deny("Supply current authority for this organization."),
        InvalidScope,
      )
    True -> authorize_path(rules, actor, action)
  }
}

fn authorize_path(
  rules: Rules(operation),
  actor: Actor,
  action: Action(operation),
) -> Decision {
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
) -> Decision {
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
  remaining: List(AgentRef),
  previous: Actor,
  decision: Decision,
  rules: Rules(operation),
  action: Action(operation),
) -> Decision {
  case decision, remaining {
    Decision(Deny(_), _), _ -> decision
    _, [] -> decision
    _, [reference, ..rest] ->
      authorize_link(
        Actor(previous.authority, append(previous.through, [reference])),
        rest,
        decision,
        rules,
        action,
      )
  }
}

fn authorize_link(
  current: Actor,
  rest: List(AgentRef),
  previous: Decision,
  rules: Rules(operation),
  action: Action(operation),
) -> Decision {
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
  previous: Decision,
) -> Decision {
  let check = index_fold(rules.entries, Check(actor, action, None), apply_entry)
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
  previous: Decision,
  explicit: Decision,
) -> Decision {
  let personal =
    index_fold(entries, Check(..check, result: None), fn(state, entry, index) {
      apply_personal(state, entry, index, previous.basis)
    })
  case personal.result {
    None -> explicit
    Some(result) -> apply_personal_restriction(explicit, result)
  }
}

// An inherited allow cannot replace the evidence for a named grant.
fn apply_personal_restriction(
  explicit: Decision,
  personal: Decision,
) -> Decision {
  case personal.verdict {
    Allow -> explicit
    _ -> apply_verdict(explicit, personal)
  }
}

fn authorize_fallback(
  rules: Rules(operation),
  check: Check(operation),
  previous: Decision,
) -> Decision {
  case rules.agent_default {
    NeedsRule -> get_decision(None, check.actor.through)
    mode -> authorize_unnamed(rules.entries, check, mode, previous)
  }
}

fn authorize_unnamed(
  entries: List(Entry(operation)),
  check: Check(operation),
  mode: AgentDefault,
  previous: Decision,
) -> Decision {
  // A named grant that failed its subject or condition cannot be replaced
  // by a broader default. A denial still only applies when it matches.
  case any(entries, has_agent_permission(_, check)) {
    True -> get_decision(None, check.actor.through)
    False ->
      apply_mode(
        mode,
        index_fold(entries, check, fn(state, entry, index) {
          apply_personal(state, entry, index, previous.basis)
        }),
      )
  }
}

fn has_agent_permission(
  entry: Entry(operation),
  check: Check(operation),
) -> Bool {
  case entry.effect, entry.matcher {
    Permit, Through(_, reference) ->
      entry.permission.operation == check.action.operation
      && last(check.actor.through) == Ok(reference)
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
  index: Int,
  carried: Basis,
) -> Check(operation) {
  case entry.matcher {
    Anyone | Owner | Role(_) ->
      apply_matcher(
        check,
        omit_carried_review(entry, index, carried),
        index,
        ThroughAny(entry.matcher),
      )
    _ -> check
  }
}

fn apply_mode(mode: AgentDefault, check: Check(operation)) -> Decision {
  case check.result, mode {
    None, _ -> get_decision(None, check.actor.through)
    Some(Decision(Deny(_), _) as refusal), _ -> refusal
    Some(personal), AsksFirst(reviewer) ->
      apply_verdict(
        personal,
        Decision(
          Ask(AnsweredBy(reviewer)),
          DefaultReview(reviewer, check.actor.through),
        ),
      )
    Some(personal), _ -> personal
  }
}

// Rule positions are stable within this evaluation only. Recheck conditions
// on the current path, but carry each inherited requirement just once.
// Equal reviewer values from different entries remain separate evidence.
fn omit_carried_review(
  entry: Entry(operation),
  index: Int,
  carried: Basis,
) -> Entry(operation) {
  case entry.permission.approval {
    None -> entry
    Some(_) -> apply_carried_review(entry, has_rule(carried, index))
  }
}

fn apply_carried_review(
  entry: Entry(operation),
  present: Bool,
) -> Entry(operation) {
  case present {
    False -> entry
    True ->
      Entry(..entry, permission: Permission(..entry.permission, approval: None))
  }
}

fn has_rule(basis: Basis, index: Int) -> Bool {
  case basis {
    MatchedRule(position, _, _) -> position == index
    Combined(first, second) -> has_rule(first, index) || has_rule(second, index)
    _ -> False
  }
}

fn authorize_one(
  rules: Rules(operation),
  actor: Actor,
  action: Action(operation),
) -> Decision {
  let check = index_fold(rules.entries, Check(actor, action, None), apply_entry)
  get_decision(check.result, actor.through)
}

fn get_decision(result: Option(Decision), path: List(AgentRef)) -> Decision {
  case result, path {
    Some(verdict), _ -> verdict
    None, [] ->
      Decision(
        Deny("Add an allow rule for this authority and operation."),
        Unmatched([]),
      )
    None, _ ->
      Decision(
        Deny("Add an allow rule with through for this agent and operation."),
        Unmatched(path),
      )
  }
}

fn apply_entry(
  check: Check(operation),
  entry: Entry(operation),
  index: Int,
) -> Check(operation) {
  apply_matcher(check, entry, index, entry.matcher)
}

fn apply_matcher(
  check: Check(operation),
  entry: Entry(operation),
  index: Int,
  matcher: Matcher,
) -> Check(operation) {
  case match_scope(check, Entry(..entry, matcher: matcher)) {
    False -> check
    True -> apply_conditions(check, entry, index)
  }
}

fn apply_conditions(
  check: Check(operation),
  entry: Entry(operation),
  index: Int,
) -> Check(operation) {
  case all(entry.permission.conditions, match_condition(_, check)) {
    False -> check
    True -> {
      let basis = MatchedRule(index, entry.matcher, check.actor.through)
      let decision = apply_entry_verdict(check.result, entry, basis)
      Check(..check, result: Some(decision))
    }
  }
}

fn add_requirement(previous: Option(Approval), next: Approval) -> Approval {
  case previous {
    None -> next
    Some(first) -> Outstanding(first, next)
  }
}

fn apply_entry_verdict(
  previous: Option(Decision),
  entry: Entry(operation),
  basis: Basis,
) -> Decision {
  let current =
    Decision(effect_to_verdict(entry.effect, entry.permission.approval), basis)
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

fn apply_verdict(first: Decision, second: Decision) -> Decision {
  case first.verdict, second.verdict {
    Deny(_), _ -> first
    _, Deny(_) -> second
    Ask(left), Ask(right) ->
      Decision(
        Ask(Outstanding(left, right)),
        Combined(first.basis, second.basis),
      )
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
  path: List(AgentRef),
) -> Bool {
  case matcher, path {
    Directly(subject), [] -> match_person(subject, person, owner)
    Through(subject, reference), [_, ..] ->
      match_agent(subject, reference, person, owner, path)
    ThroughAny(subject), [_, ..] -> match_person(subject, person, owner)
    _, [] -> match_person(matcher, person, owner)
    _, _ -> False
  }
}

fn match_agent(
  matcher: Matcher,
  agent: AgentRef,
  person: Principal,
  owner: Option(String),
  path: List(AgentRef),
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

fn rule_fault_to_error(cause: RuleFault) -> Error(RuleFault) {
  Invalid("Invalid saved authorization rules", cause)
}

fn build_names(
  entries: List(#(String, value)),
  kind: ReferenceKind,
) -> Result(Names(value), RuleFault) {
  try_fold(entries, Names(kind, new(), new()), add_name)
}

fn add_name(
  names: Names(value),
  entry: #(String, value),
) -> Result(Names(value), RuleFault) {
  let #(key, value) = entry
  case has_key(names.by_name, key), has_key(names.by_value, value) {
    False, False ->
      Ok(Names(
        names.kind,
        insert(names.by_name, key, value),
        insert(names.by_value, value, key),
      ))
    _, _ -> Error(AmbiguousReference(names.kind))
  }
}

fn name_to_json(value: value, names: Names(value)) -> Result(Json, RuleFault) {
  case get(names.by_value, value) {
    Ok(name) -> Ok(string(name))
    Error(Nil) -> Error(UnregisteredValue(names.kind))
  }
}

fn mode_to_json(
  mode: AgentDefault,
  names: RuleNames(operation),
) -> Result(Json, RuleFault) {
  case mode {
    NeedsRule -> Ok(object([#("type", string("needs_rule"))]))
    Inherits -> Ok(object([#("type", string("inherits"))]))
    AsksFirst(matcher) -> review_mode_to_json(matcher, names)
  }
}

fn review_mode_to_json(
  matcher: Matcher,
  names: RuleNames(operation),
) -> Result(Json, RuleFault) {
  use reviewer <- try(matcher_to_json(matcher, names.matchers))
  Ok(object([#("type", string("asks_first")), #("reviewer", reviewer)]))
}

fn entry_to_json(
  entry: Entry(operation),
  names: RuleNames(operation),
) -> Result(Json, RuleFault) {
  use Nil <- try(validate_conditions(entry.permission.conditions))
  use who <- try(matcher_to_json(entry.matcher, names.matchers))
  use operation <- try(name_to_json(
    entry.permission.operation,
    names.operations,
  ))
  use approval <- try(binding_to_json(entry.permission.approval, names))
  Ok(
    object([
      #("effect", effect_to_json(entry.effect)),
      #("matcher", who),
      #("operation", operation),
      #("approval", approval),
      #("conditions", preprocessed_array([])),
    ]),
  )
}

fn validate_conditions(conditions: List(value)) -> Result(Nil, RuleFault) {
  case conditions {
    [] -> Ok(Nil)
    [_, ..] -> Error(CodeOnlyCondition)
  }
}

fn effect_to_json(effect: Effect) -> Json {
  case effect {
    Permit -> string("allow")
    Refuse -> string("deny")
  }
}

fn binding_to_json(
  binding: Option(Approval),
  names: RuleNames(operation),
) -> Result(Json, RuleFault) {
  case binding {
    None -> Ok(null())
    Some(approval) -> approval_to_json(approval, names)
  }
}

fn approval_to_json(
  approval: Approval,
  names: RuleNames(operation),
) -> Result(Json, RuleFault) {
  case approval {
    AnsweredBy(matcher) -> reviewer_to_json(matcher, names)
    Outstanding(first, second) -> requirements_to_json(first, second, names)
    ByPolicy(reference) -> policy_to_json(reference, names)
  }
}

fn policy_to_json(
  reference: ReviewPolicyRef,
  names: RuleNames(operation),
) -> Result(Json, RuleFault) {
  use Nil <- try(validate_policy(reference, names))
  Ok(
    object([
      #("policy", string(reference.id)),
      #("version", string(reference.version)),
    ]),
  )
}

fn validate_policy(
  reference: ReviewPolicyRef,
  names: RuleNames(operation),
) -> Result(Nil, RuleFault) {
  case set.contains(names.policies, reference) {
    True -> Ok(Nil)
    False -> Error(UnregisteredPolicy(reference))
  }
}

fn reviewer_to_json(
  matcher: Matcher,
  names: RuleNames(operation),
) -> Result(Json, RuleFault) {
  use reviewer <- try(matcher_to_json(matcher, names.matchers))
  Ok(object([#("reviewer", reviewer)]))
}

fn requirements_to_json(
  first: Approval,
  second: Approval,
  names: RuleNames(operation),
) -> Result(Json, RuleFault) {
  use left <- try(approval_to_json(first, names))
  use right <- try(approval_to_json(second, names))
  Ok(object([#("first", left), #("second", right)]))
}

fn parse_rules(
  data: Dynamic,
  names: RuleNames(operation),
) -> Result(Rules(operation), RuleFault) {
  use Nil <- try(validate_keys(data, ["entries", "mode"]))
  use mode <- try(parse_member(data, "mode", dynamic))
  use setting <- try(parse_mode(mode, names))
  use entries <- try(parse_member(data, "entries", list(dynamic)))
  use rules <- try(try_map(entries, parse_entry(_, names)))
  Ok(Rules(rules, setting))
}

fn parse_member(
  data: Dynamic,
  key: String,
  decoder: Decoder(value),
) -> Result(value, RuleFault) {
  run(data, at([key], decoder))
  |> map_error(UnableToDecode)
  |> map_error(InvalidRuleJson)
}

fn parse_keys(data: Dynamic) -> Result(List(String), RuleFault) {
  use fields <- try(
    run(data, dict(text, dynamic))
    |> map_error(UnableToDecode)
    |> map_error(InvalidRuleJson),
  )
  Ok(sort(keys(fields), compare))
}

fn validate_keys(
  data: Dynamic,
  expected: List(String),
) -> Result(Nil, RuleFault) {
  use fields <- try(parse_keys(data))
  case fields == expected {
    True -> Ok(Nil)
    False -> Error(InvalidRuleShape)
  }
}

fn parse_reference(
  data: Dynamic,
  key: String,
  names: Names(value),
) -> Result(value, RuleFault) {
  use name <- try(parse_member(data, key, text))
  find_registration(name, names)
}

fn find_registration(
  name: String,
  names: Names(value),
) -> Result(value, RuleFault) {
  case get(names.by_name, name) {
    Ok(value) -> Ok(value)
    Error(Nil) -> Error(UnknownReference(names.kind, name))
  }
}

fn parse_mode(
  data: Dynamic,
  names: RuleNames(operation),
) -> Result(AgentDefault, RuleFault) {
  use kind <- try(parse_member(data, "type", text))
  apply_mode_name(kind, data, names)
}

fn apply_mode_name(
  kind: String,
  data: Dynamic,
  names: RuleNames(operation),
) -> Result(AgentDefault, RuleFault) {
  case kind {
    "needs_rule" -> parse_plain_mode(data, NeedsRule)
    "inherits" -> parse_plain_mode(data, Inherits)
    "asks_first" -> parse_review_mode(data, names)
    _ -> Error(UnknownMode)
  }
}

fn parse_plain_mode(
  data: Dynamic,
  mode: AgentDefault,
) -> Result(AgentDefault, RuleFault) {
  use Nil <- try(validate_keys(data, ["type"]))
  Ok(mode)
}

fn parse_review_mode(
  data: Dynamic,
  names: RuleNames(operation),
) -> Result(AgentDefault, RuleFault) {
  use Nil <- try(validate_keys(data, ["reviewer", "type"]))
  parse_matcher(data, "reviewer", names.matchers) |> map(AsksFirst)
}

fn parse_entry(
  data: Dynamic,
  names: RuleNames(operation),
) -> Result(Entry(operation), RuleFault) {
  use Nil <- try(
    validate_keys(data, [
      "approval",
      "conditions",
      "effect",
      "matcher",
      "operation",
    ]),
  )
  use conditions <- try(parse_member(data, "conditions", list(dynamic)))
  use Nil <- try(validate_conditions(conditions))
  use effect <- try(parse_member(data, "effect", text))
  use decision <- try(parse_effect(effect))
  use who <- try(parse_matcher(data, "matcher", names.matchers))
  use operation <- try(parse_reference(data, "operation", names.operations))
  use binding <- try(parse_member(data, "approval", optional(dynamic)))
  use approval <- try(parse_binding(binding, names))
  Ok(Entry(who, Permission(operation, [], approval), decision))
}

fn parse_effect(effect: String) -> Result(Effect, RuleFault) {
  case effect {
    "allow" -> Ok(Permit)
    "deny" -> Ok(Refuse)
    _ -> Error(UnknownEffect)
  }
}

fn parse_binding(
  binding: Option(Dynamic),
  names: RuleNames(operation),
) -> Result(Option(Approval), RuleFault) {
  case binding {
    None -> Ok(None)
    Some(data) -> parse_approval(data, names) |> map(Some)
  }
}

fn parse_approval(
  data: Dynamic,
  names: RuleNames(operation),
) -> Result(Approval, RuleFault) {
  use fields <- try(parse_keys(data))
  apply_approval_fields(fields, data, names)
}

fn apply_approval_fields(
  fields: List(String),
  data: Dynamic,
  names: RuleNames(operation),
) -> Result(Approval, RuleFault) {
  case fields {
    ["reviewer"] ->
      parse_matcher(data, "reviewer", names.matchers) |> map(AnsweredBy)
    ["first", "second"] -> parse_requirements(data, names)
    ["policy", "version"] -> parse_policy(data, names)
    _ -> Error(UnknownApproval)
  }
}

fn parse_requirements(
  data: Dynamic,
  names: RuleNames(operation),
) -> Result(Approval, RuleFault) {
  use first <- try(parse_member(data, "first", dynamic))
  use left <- try(parse_approval(first, names))
  use second <- try(parse_member(data, "second", dynamic))
  use right <- try(parse_approval(second, names))
  Ok(Outstanding(left, right))
}

fn parse_policy(
  data: Dynamic,
  names: RuleNames(operation),
) -> Result(Approval, RuleFault) {
  use id <- try(parse_member(data, "policy", text))
  use version <- try(parse_member(data, "version", text))
  let reference = ReviewPolicyRef(id, version)
  use Nil <- try(validate_policy(reference, names))
  Ok(ByPolicy(reference))
}

fn matcher_to_json(
  matcher: Matcher,
  names: Names(Matcher),
) -> Result(Json, RuleFault) {
  use key <- try(name_to_json(matcher, names))
  case get_agent_refs(matcher) {
    [] -> Ok(key)
    references ->
      Ok(
        object([
          #("name", key),
          #("agents", array(references, agent_ref_to_json)),
        ]),
      )
  }
}

fn agent_ref_to_json(reference: AgentRef) -> Json {
  string(uuid_to_string(reference.id))
}

fn get_agent_refs(matcher: Matcher) -> List(AgentRef) {
  case matcher {
    Through(person, reference) -> [reference, ..get_agent_refs(person)]
    Itself(reference) -> [reference]
    Directly(person) | ThroughAny(person) -> get_agent_refs(person)
    Anyone | Owner | Role(_) -> []
  }
}

fn parse_matcher(
  data: Dynamic,
  key: String,
  names: Names(Matcher),
) -> Result(Matcher, RuleFault) {
  let decoder =
    one_of(decode.map(text, PlainMatcher), or: [
      decode.map(dynamic, BoundMatcher),
    ])
  use stored <- try(parse_member(data, key, decoder))
  case stored {
    PlainMatcher(name) -> validate_binding(name, [], names)
    BoundMatcher(binding) -> parse_agent_binding(binding, names)
  }
}

fn parse_agent_binding(
  data: Dynamic,
  names: Names(Matcher),
) -> Result(Matcher, RuleFault) {
  use Nil <- try(validate_keys(data, ["agents", "name"]))
  use name <- try(parse_member(data, "name", text))
  use ids <- try(parse_member(data, "agents", list(text)))
  use references <- try(try_map(ids, parse_agent_id))
  validate_binding(name, references, names)
}

fn parse_agent_id(value: String) -> Result(AgentRef, RuleFault) {
  from_string(value) |> map(AgentRef) |> map_error(InvalidAgentId)
}

fn validate_binding(
  name: String,
  expected: List(AgentRef),
  names: Names(Matcher),
) -> Result(Matcher, RuleFault) {
  use registered <- try(find_registration(name, names))
  case get_agent_refs(registered) == expected {
    True -> Ok(registered)
    False -> Error(AgentBindingChanged)
  }
}
