import dream_access.{
  type RuleFault, type RuleNames, type Rules, add_rule_entries,
  deserialize_rules,
}
import dream_errors.{type Error}
import gleam/result.{try}

pub fn apply_saved_entries(
  base: Rules(operation),
  saved: String,
  names: RuleNames(operation),
) -> Result(Rules(operation), Error(RuleFault)) {
  use local <- try(deserialize_rules(saved, using: names))
  Ok(add_rule_entries(base, from: local))
}
