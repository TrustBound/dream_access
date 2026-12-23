import dream_access.{
  type Verdict, Action, Actor, ForPerson, Principal, allow, anyone,
  authorize_action, deny, permission, role, rules,
}
import gleam/option.{None}

type Operation {
  Read
}

pub fn basic() -> Verdict {
  let policy =
    rules()
    |> allow(anyone(), to: permission(Read))
    |> deny(role("guest"), to: permission(Read))
  let person = Principal("sam", "studio", ["guest"])
  authorize_action(
    policy,
    Actor(ForPerson(person), []),
    Action(Read, "studio", None),
  )
  // -> Deny("An explicit deny rule applies.")
}
