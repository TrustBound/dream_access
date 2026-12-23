import dream_access.{
  type Verdict, Action, Actor, AsItself, Principal, allow, authorize_action,
  create_agent_ref, itself, permission, rules,
}
import dream_uuid.{namespace_url}
import gleam/option.{None}

pub fn self() -> Verdict {
  // A fixture for the stable UUID loaded by the harness.
  let indexer = create_agent_ref(namespace_url)
  let policy = rules() |> allow(itself(indexer), to: permission("list"))
  let sponsor = Principal("sam", "studio", [])
  let actor = Actor(AsItself(indexer, "studio", [sponsor]), [])
  authorize_action(policy, actor, Action("list", "studio", None))
  // -> Allow
}
