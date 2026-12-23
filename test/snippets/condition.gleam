import dream_access.{
  type Action, type Actor, type Verdict, Action, Actor, ForPerson, Principal,
  allow, authorize_action, owner, permission, rules, when,
}
import gleam/option.{Some}

pub fn condition() -> Verdict {
  let policy =
    rules() |> allow(owner(), to: when(permission("edit"), is_personal))
  let actor = Actor(ForPerson(Principal("sam", "studio", [])), [])
  authorize_action(policy, actor, Action("edit", "studio", Some("sam")))
  // -> Allow
}

fn is_personal(actor: Actor, action: Action(String)) -> Bool {
  actor.through == [] && action.organization == "studio"
}
