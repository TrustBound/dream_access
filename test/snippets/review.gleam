import dream_access.{
  type Verdict, Action, Actor, ForPerson, Principal, add_approval, allow, anyone,
  ask, authorize_action, permission, role, rules,
}
import gleam/option.{None}

pub fn review() -> Verdict {
  let approval = ask(answered_by: role("reviewer"))
  let policy =
    rules() |> allow(anyone(), to: add_approval(permission("edit"), approval))
  let actor = Actor(ForPerson(Principal("sam", "studio", [])), [])
  authorize_action(policy, actor, Action("edit", "studio", None))
  // -> Ask(approval)
}
