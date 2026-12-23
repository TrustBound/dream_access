import dream_access.{
  type Verdict, Action, Actor, AsItself, Principal, allow, authorize_action,
  itself, permission, rules,
}
import gleam/option.{None}

pub fn self() -> Verdict {
  let policy = rules() |> allow(itself("indexer"), to: permission("list"))
  let sponsor = Principal("sam", "studio", [])
  let actor = Actor(AsItself("indexer", "studio", [sponsor]), [])
  authorize_action(policy, actor, Action("list", "studio", None))
  // -> Allow
}
