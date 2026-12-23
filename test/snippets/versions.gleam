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
