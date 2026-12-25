//// Downstream package using public rule and testing modules only.

import dream_access.{
  Action, Actor, AllRows, Allow, Ask, ByPolicy, Deny, ForPerson, GrantId,
  NoAudience, Principal, ReviewPolicyRef, SharedAccess, StandingInFor,
  add_approval, add_review_policy, allow, anyone, authorize_action,
  authorize_audience, authorize_with_audit, create_agent_ref,
  create_review_requirement, create_rule_names, deserialize_rules, permission,
  role, rules, serialize_rules, through,
}
import dream_access/testing.{Allowed, Different, Refused, match_verdict}
import dream_uuid.{namespace_oid, namespace_url}
import gleam/io.{println}
import gleam/option.{None, Some}

import operation.{Edit, Read}

pub fn main() {
  let support = role("support")
  let finance = role("finance")
  let key = create_agent_ref(namespace_oid)
  let path = through(anyone(), key)
  let review = ReviewPolicyRef("editorial", "v2")
  let person = Principal("lee", "studio", ["support"])
  let reader = Actor(ForPerson(person), [])
  let colleague = Actor(ForPerson(Principal("kim", "studio", ["finance"])), [])
  let policy =
    rules()
    |> allow(support, to: permission(Read))
    |> allow(finance, to: permission(Read))
    |> allow(path, to: permission(Read))
    |> allow(
      support,
      to: permission(Edit)
        |> add_approval(create_review_requirement(policy: review)),
    )
  let assert Ok(registry) =
    create_rule_names(operations: [#("read", Read), #("edit", Edit)], matchers: [
      #("support", support),
      #("finance", finance),
      #("delegated", path),
    ])
  let names = registry |> add_review_policy(review)
  let assert Ok(saved) = serialize_rules(policy, using: names)
  let assert Ok(restored) = deserialize_rules(saved, using: names)
  let assert Ask(ByPolicy(ReviewPolicyRef("editorial", "v2"))) =
    authorize_action(restored, reader, Action(Edit, "studio", None))
  let assert SharedAccess(AllRows(first), [AllRows(second)]) =
    authorize_audience(restored, Read, by: reader, readers: [Some(colleague)])
  let assert True = #(first, second) == #(reader, colleague)
  let assert NoAudience(_) =
    authorize_audience(restored, Read, by: reader, readers: [None])
  let action = Action(Read, "studio", None)
  let assert Allow =
    authorize_action(restored, Actor(ForPerson(person), [key]), action)
  // The application verifies the grant before constructing the actor.
  let grant = GrantId("current")
  let stand_in = Actor(StandingInFor(person, grant), [key])
  let assert SharedAccess(AllRows(delegated_reader), [AllRows(witness)]) =
    authorize_audience(restored, Read, by: stand_in, readers: [Some(colleague)])
  let assert True = #(delegated_reader, witness) == #(stand_in, colleague)
  let record = authorize_with_audit(restored, stand_in, action)
  let assert True = #(record.actor, record.verdict) == #(stand_in, Allow)
  let former = Principal(..person, roles: [])
  let revoked = Actor(StandingInFor(former, grant), [key])
  let assert NoAudience(_) =
    authorize_audience(restored, Read, by: reader, readers: [Some(revoked)])
  let helper = Actor(stand_in.authority, [key, create_agent_ref(namespace_url)])
  let denied = authorize_with_audit(restored, helper, action)
  let assert Deny(_) = denied.verdict
  let assert True = denied.actor == helper
  let other = Actor(ForPerson(person), [create_agent_ref(namespace_url)])
  let refusal = authorize_action(restored, other, action)
  let assert Deny(_) = refusal
  let assert Different(Allowed, Refused) = match_verdict(refusal, Allow)
  println(
    "Independent public policy, delegation and shared audience checks passed.",
  )
}
