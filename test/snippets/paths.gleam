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
