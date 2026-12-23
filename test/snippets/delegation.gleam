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
