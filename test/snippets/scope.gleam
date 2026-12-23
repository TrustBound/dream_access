import dream_access.{
  type Access, Actor, ForPerson, Principal, allow, authorize_access, owner,
  permission, rules,
}

pub fn scope() -> Access {
  let policy = rules() |> allow(owner(), to: permission("read"))
  let person = Principal("kim", "studio", ["editor"])
  authorize_access(policy, Actor(ForPerson(person), []), "read")
  // -> OwnAccess("studio", "kim")
}
