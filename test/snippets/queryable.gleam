import dream_access.{
  type QuerySupport, add_approval, allow, anyone, ask, permission, role, rules,
  validate_access,
}

pub fn queryable() -> QuerySupport {
  let check = ask(answered_by: role("reviewer"))
  let policy =
    rules() |> allow(anyone(), to: add_approval(permission("edit"), check))
  validate_access(policy, "edit")
}
