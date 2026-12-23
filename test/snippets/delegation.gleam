import dream_access.{
  type Verdict, Action, Actor, AsksFirst, ForPerson, Principal, allow,
  authorize_action, permission, role, rules, set_agent_default,
}
import gleam/option.{None}

pub fn delegation() -> Verdict {
  let policy =
    rules()
    |> set_agent_default(AsksFirst(role("reviewer")))
    |> allow(role("member"), to: permission("read"))
  let person = Principal("sam", "studio", ["member"])
  let actor = Actor(ForPerson(person), ["assistant"])
  authorize_action(policy, actor, Action("read", "studio", None))
  // -> Ask(AnsweredBy(role("reviewer")))
}
