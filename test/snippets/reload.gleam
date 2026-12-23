import dream_access.{
  type Rules, Inherits, allow, get_agent_default, permission, role, rules,
  set_agent_default,
}

pub fn reload() -> Rules(String) {
  let current = rules() |> set_agent_default(Inherits)
  rules()
  |> set_agent_default(get_agent_default(current))
  |> allow(role("member"), to: permission("read"))
}
