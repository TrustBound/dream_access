import dream_access.{
  type AudienceAccess, Actor, ForPerson, Principal, allow, authorize_audience,
  permission, role, rules,
}
import gleam/option.{Some}

pub fn audience() -> AudienceAccess {
  let policy =
    rules()
    |> allow(role("support"), to: permission("read"))
    |> allow(role("finance"), to: permission("read"))
  let lee = Actor(ForPerson(Principal("lee", "lab", ["support"])), [])
  let kim = Actor(ForPerson(Principal("kim", "lab", ["finance"])), [])
  authorize_audience(policy, "read", by: lee, readers: [Some(kim)])
}
