import dream_access.{
  type AuditRecord, Action, Actor, ForPerson, Principal, allow,
  authorize_with_audit, permission, role, rules,
}
import gleam/option.{None}

pub fn audit() -> AuditRecord(String) {
  let policy = rules() |> allow(role("reviewer"), to: permission("read"))
  let actor = Actor(ForPerson(Principal("lee", "lab", ["reviewer"])), [])
  authorize_with_audit(policy, actor, Action("read", "lab", None))
}
