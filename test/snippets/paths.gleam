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
