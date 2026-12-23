import dream_access.{
  type AgentRef, type Rules, allow, anyone, permission, role, rules, through,
}

pub fn explicit_delegation(
  key: AgentRef,
  operation: operation,
) -> Rules(operation) {
  rules()
  |> allow(role("member"), to: permission(operation))
  |> allow(through(anyone(), key), to: permission(operation))
}
