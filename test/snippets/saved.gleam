import dream_access.{
  type RuleFault, type Verdict, Action, Actor, ForPerson, Principal, allow,
  authorize_action, create_rule_names, deserialize_rules, permission, role,
  rules, serialize_rules,
}
import dream_errors.{type Error}
import gleam/option.{None}
import gleam/result.{try}

pub fn saved() -> Result(Verdict, Error(RuleFault)) {
  let editor = role("editor")
  use names <- try(
    create_rule_names(operations: [#("read", "read")], matchers: [
      #("editor", editor),
    ]),
  )
  let policy = rules() |> allow(editor, to: permission("read"))
  use encoded <- try(serialize_rules(policy, using: names))
  use restored <- try(deserialize_rules(encoded, using: names))
  let actor = Actor(ForPerson(Principal("lee", "lab", ["editor"])), [])
  Ok(authorize_action(restored, actor, Action("read", "lab", None)))
}
