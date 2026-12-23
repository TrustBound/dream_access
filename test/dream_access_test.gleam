//// Exercise authorization only through the public interface.

import dream_access.{
  type Action, type Actor, Action, Actor, Allow, AnsweredBy, AsItself, Ask,
  ByPolicy, Deny, ForPerson, GrantId, Outstanding, Principal, ReviewPolicyRef,
  StandingInFor, add_approval, allow, anyone, ask, authorize_action,
  create_any_agent_matcher, create_review_requirement, deny, directly, itself,
  owner, permission, role, rules, through, when,
}
import dream_test/coverage.{json_path, minimum_percent, show_missing}
import dream_test/matchers.{be_equal, or_fail_with, should}
import dream_test/reporters/bdd
import dream_test/runner.{exit_on_failure, results_reporters, run}
import dream_test/suite.{type TestSuite}
import dream_test/unit.{describe, it}
import gleam/option.{None, Some}
import snippets/basic.{basic}
import snippets/condition.{condition}
import snippets/paths.{paths}
import snippets/policy.{policy}
import snippets/review.{review}
import snippets/self.{self}

type Operation {
  Read
  Edit
}

pub fn main() {
  runner.new([tests()])
  |> results_reporters([bdd.new()])
  |> runner.coverage(
    coverage.new()
    |> show_missing()
    |> minimum_percent(100.0)
    |> json_path("build/coverage/coverage.json"),
  )
  |> exit_on_failure()
  |> run()
}

pub fn tests() -> TestSuite {
  describe("Authority and delegation", [
    it("refuse an empty policy", fn() {
      // Arrange
      let policy = rules()
      let person = Principal("lee", "lab", ["editor"])
      let actor = Actor(ForPerson(person), [])
      let action = Action(Read, "lab", Some("lee"))

      // Act
      let actual = authorize_action(policy, actor, action)

      // Assert
      actual
      |> should
      |> be_equal(Deny("Add an allow rule for this authority and operation."))
      |> or_fail_with("Expected the operation to refuse an empty policy")
    }),
    it("permit a person without roles", fn() {
      // Arrange
      let policy = rules() |> allow(anyone(), to: permission(Read))
      let person = Principal("lee", "lab", [])
      let actor = Actor(ForPerson(person), [])
      let action = Action(Read, "lab", Some("lee"))

      // Act
      let actual = authorize_action(policy, actor, action)

      // Assert
      actual
      |> should
      |> be_equal(Allow)
      |> or_fail_with("Expected the operation to permit a person without roles")
    }),
    it("refuse a different operation", fn() {
      // Arrange
      let policy = rules() |> allow(anyone(), to: permission(Read))
      let person = Principal("lee", "lab", ["editor"])
      let actor = Actor(ForPerson(person), [])
      let action = Action(Edit, "lab", None)

      // Act
      let actual = authorize_action(policy, actor, action)

      // Assert
      actual
      |> should
      |> be_equal(Deny("Add an allow rule for this authority and operation."))
      |> or_fail_with("Expected the operation to refuse a different operation")
    }),
    it("permit the matching role", fn() {
      // Arrange
      let policy = rules() |> allow(role("editor"), to: permission(Read))
      let person = Principal("lee", "lab", ["editor"])
      let actor = Actor(ForPerson(person), [])
      let action = Action(Read, "lab", Some("lee"))

      // Act
      let actual = authorize_action(policy, actor, action)

      // Assert
      actual
      |> should
      |> be_equal(Allow)
      |> or_fail_with("Expected the operation to permit the matching role")
    }),
    it("refuse the wrong role", fn() {
      // Arrange
      let policy = rules() |> allow(role("editor"), to: permission(Read))
      let person = Principal("lee", "lab", ["reader"])
      let actor = Actor(ForPerson(person), [])
      let action = Action(Read, "lab", Some("lee"))

      // Act
      let actual = authorize_action(policy, actor, action)

      // Assert
      actual
      |> should
      |> be_equal(Deny("Add an allow rule for this authority and operation."))
      |> or_fail_with("Expected the operation to refuse the wrong role")
    }),
    it("require the current organization even with the same role", fn() {
      // Arrange
      let policy = rules() |> allow(role("editor"), to: permission(Read))
      let person = Principal("lee", "lab", ["editor"])
      let actor = Actor(ForPerson(person), [])
      let action = Action(Read, "other", Some("lee"))

      // Act
      let actual = authorize_action(policy, actor, action)

      // Assert
      actual
      |> should
      |> be_equal(Deny("Supply current authority for this organization."))
      |> or_fail_with(
        "Expected the operation to require the current organization even with the same role",
      )
    }),
    it("honor a matching owner", fn() {
      // Arrange
      let policy = rules() |> allow(owner(), to: permission(Read))
      let person = Principal("lee", "lab", ["editor"])
      let actor = Actor(ForPerson(person), [])
      let action = Action(Read, "lab", Some("lee"))

      // Act
      let actual = authorize_action(policy, actor, action)

      // Assert
      actual
      |> should
      |> be_equal(Allow)
      |> or_fail_with("Expected the operation to honor a matching owner")
    }),
    it("reject an unrelated owner", fn() {
      // Arrange
      let policy = rules() |> allow(owner(), to: permission(Read))
      let person = Principal("lee", "lab", ["editor"])
      let actor = Actor(ForPerson(person), [])
      let action = Action(Read, "lab", Some("other"))

      // Act
      let actual = authorize_action(policy, actor, action)

      // Assert
      actual
      |> should
      |> be_equal(Deny("Add an allow rule for this authority and operation."))
      |> or_fail_with("Expected the operation to reject an unrelated owner")
    }),
    it("reject missing ownership", fn() {
      // Arrange
      let policy = rules() |> allow(owner(), to: permission(Read))
      let person = Principal("lee", "lab", ["editor"])
      let actor = Actor(ForPerson(person), [])
      let action = Action(Read, "lab", None)

      // Act
      let actual = authorize_action(policy, actor, action)

      // Assert
      actual
      |> should
      |> be_equal(Deny("Add an allow rule for this authority and operation."))
      |> or_fail_with("Expected the operation to reject missing ownership")
    }),
    it("preserve a denial when an allow comes last", fn() {
      // Arrange
      let policy =
        rules()
        |> deny(role("editor"), to: permission(Read))
        |> allow(anyone(), to: permission(Read))
      let person = Principal("lee", "lab", ["editor"])
      let actor = Actor(ForPerson(person), [])
      let action = Action(Read, "lab", Some("lee"))

      // Act
      let actual = authorize_action(policy, actor, action)

      // Assert
      actual
      |> should
      |> be_equal(Deny("An explicit deny rule applies."))
      |> or_fail_with(
        "Expected the operation to preserve a denial when an allow comes last",
      )
    }),
    it("honor a denial added last", fn() {
      // Arrange
      let policy =
        rules()
        |> allow(anyone(), to: permission(Read))
        |> deny(role("editor"), to: permission(Read))
      let person = Principal("lee", "lab", ["editor"])
      let actor = Actor(ForPerson(person), [])
      let action = Action(Read, "lab", Some("lee"))

      // Act
      let actual = authorize_action(policy, actor, action)

      // Assert
      actual
      |> should
      |> be_equal(Deny("An explicit deny rule applies."))
      |> or_fail_with("Expected the operation to honor a denial added last")
    }),
    it("preserve an earlier condition when another succeeds", fn() {
      // Arrange
      let policy =
        rules()
        |> allow(
          anyone(),
          to: permission(Read) |> when(is_guest) |> when(is_member),
        )
      let person = Principal("lee", "lab", ["editor"])
      let actor = Actor(ForPerson(person), [])
      let action = Action(Read, "lab", Some("lee"))

      // Act
      let actual = authorize_action(policy, actor, action)

      // Assert
      actual
      |> should
      |> be_equal(Deny("Add an allow rule for this authority and operation."))
      |> or_fail_with(
        "Expected the operation to preserve an earlier condition when another succeeds",
      )
    }),
    it("permit a matching named condition", fn() {
      // Arrange
      let policy =
        rules() |> allow(anyone(), to: when(permission(Read), is_member))
      let person = Principal("lee", "lab", ["editor"])
      let actor = Actor(ForPerson(person), [])
      let action = Action(Read, "lab", Some("lee"))

      // Act
      let actual = authorize_action(policy, actor, action)

      // Assert
      actual
      |> should
      |> be_equal(Allow)
      |> or_fail_with(
        "Expected the operation to permit a matching named condition",
      )
    }),
    it("avoid granting an unnamed agent the direct permission", fn() {
      // Arrange
      let policy = rules() |> allow(role("editor"), to: permission(Read))
      let person = Principal("lee", "lab", ["editor"])
      let actor = Actor(ForPerson(person), ["reader"])
      let action = Action(Read, "lab", Some("lee"))

      // Act
      let actual = authorize_action(policy, actor, action)

      // Assert
      actual
      |> should
      |> be_equal(Deny(
        "Add an allow rule with through for this agent and operation.",
      ))
      |> or_fail_with(
        "Expected the operation to avoid granting an unnamed agent the direct permission",
      )
    }),
    it("distinguish a direct-only permission", fn() {
      // Arrange
      let policy = rules() |> allow(directly(anyone()), to: permission(Read))
      let person = Principal("lee", "lab", ["editor"])
      let actor = Actor(ForPerson(person), ["reader"])
      let action = Action(Read, "lab", Some("lee"))

      // Act
      let actual = authorize_action(policy, actor, action)

      // Assert
      actual
      |> should
      |> be_equal(Deny(
        "Add an allow rule with through for this agent and operation.",
      ))
      |> or_fail_with(
        "Expected the operation to distinguish a direct-only permission",
      )
    }),
    it("permit only a named agent with matching personal authority", fn() {
      // Arrange
      let policy =
        rules()
        |> allow(role("editor"), to: permission(Read))
        |> allow(through(role("editor"), "reader"), to: permission(Read))
      let person = Principal("lee", "lab", ["editor"])
      let actor = Actor(ForPerson(person), ["reader"])
      let action = Action(Read, "lab", Some("lee"))

      // Act
      let actual = authorize_action(policy, actor, action)

      // Assert
      actual
      |> should
      |> be_equal(Allow)
      |> or_fail_with(
        "Expected the operation to permit only a named agent with matching personal authority",
      )
    }),
    it("refuse a different agent", fn() {
      // Arrange
      let policy =
        rules()
        |> allow(role("editor"), to: permission(Read))
        |> allow(through(role("editor"), "reader"), to: permission(Read))
      let person = Principal("lee", "lab", ["editor"])
      let actor = Actor(ForPerson(person), ["writer"])
      let action = Action(Read, "lab", Some("lee"))

      // Act
      let actual = authorize_action(policy, actor, action)

      // Assert
      actual
      |> should
      |> be_equal(Deny(
        "Add an allow rule with through for this agent and operation.",
      ))
      |> or_fail_with("Expected the operation to refuse a different agent")
    }),
    it("prevent a grant to an agent expanding personal authority", fn() {
      // Arrange
      let policy =
        rules() |> allow(through(anyone(), "reader"), to: permission(Read))
      let person = Principal("lee", "lab", ["editor"])
      let actor = Actor(ForPerson(person), ["reader"])
      let action = Action(Read, "lab", Some("lee"))

      // Act
      let actual = authorize_action(policy, actor, action)

      // Assert
      actual
      |> should
      |> be_equal(Deny("Add an allow rule for this authority and operation."))
      |> or_fail_with(
        "Expected the operation to prevent a grant to an agent expanding personal authority",
      )
    }),
    it("enforce a personal denial even with an agent rule", fn() {
      // Arrange
      let policy =
        rules()
        |> allow(role("editor"), to: permission(Read))
        |> allow(through(role("editor"), "reader"), to: permission(Read))
        |> deny(role("editor"), to: permission(Read))
      let person = Principal("lee", "lab", ["editor"])
      let actor = Actor(ForPerson(person), ["reader"])
      let action = Action(Read, "lab", Some("lee"))

      // Act
      let actual = authorize_action(policy, actor, action)

      // Assert
      actual
      |> should
      |> be_equal(Deny("An explicit deny rule applies."))
      |> or_fail_with(
        "Expected the operation to enforce a personal denial even with an agent rule",
      )
    }),
    it("reject a denied helper despite a broader delegation", fn() {
      // Arrange
      let policy =
        rules()
        |> allow(role("editor"), to: permission(Read))
        |> allow(through(role("editor"), "reader"), to: permission(Read))
        |> allow(through(anyone(), "helper"), to: permission(Read))
        |> deny(through(anyone(), "helper"), to: permission(Read))
      let person = Principal("lee", "lab", ["editor"])
      let actor = Actor(ForPerson(person), ["reader", "helper"])
      let action = Action(Read, "lab", Some("lee"))

      // Act
      let actual = authorize_action(policy, actor, action)

      // Assert
      actual
      |> should
      |> be_equal(Deny("An explicit deny rule applies."))
      |> or_fail_with(
        "Expected the operation to reject a denied helper despite a broader delegation",
      )
    }),
    it("require the outer agent as well as the inner one", fn() {
      // Arrange
      let policy =
        rules()
        |> allow(role("editor"), to: permission(Read))
        |> allow(through(role("editor"), "reader"), to: permission(Read))
      let person = Principal("lee", "lab", ["editor"])
      let actor = Actor(ForPerson(person), ["helper", "reader"])
      let action = Action(Read, "lab", Some("lee"))

      // Act
      let actual = authorize_action(policy, actor, action)

      // Assert
      actual
      |> should
      |> be_equal(Deny(
        "Add an allow rule with through for this agent and operation.",
      ))
      |> or_fail_with(
        "Expected the operation to require the outer agent as well as the inner one",
      )
    }),
    it("check each named agent in order", fn() {
      // Arrange
      let policy =
        rules()
        |> allow(role("editor"), to: permission(Read))
        |> allow(through(role("editor"), "reader"), to: permission(Read))
        |> allow(through(anyone(), "helper"), to: permission(Read))
      let person = Principal("lee", "lab", ["editor"])
      let actor = Actor(ForPerson(person), ["reader", "helper"])
      let action = Action(Read, "lab", Some("lee"))

      // Act
      let actual = authorize_action(policy, actor, action)

      // Assert
      actual
      |> should
      |> be_equal(Allow)
      |> or_fail_with(
        "Expected the operation to check each named agent in order",
      )
    }),
    it("permit a delegated person through any agent", fn() {
      // Arrange
      let policy =
        rules()
        |> allow(role("editor"), to: permission(Read))
        |> allow(create_any_agent_matcher(anyone()), to: permission(Read))
      let person = Principal("lee", "lab", ["editor"])
      let actor = Actor(ForPerson(person), ["reader"])
      let action = Action(Read, "lab", Some("lee"))

      // Act
      let actual = authorize_action(policy, actor, action)

      // Assert
      actual
      |> should
      |> be_equal(Allow)
      |> or_fail_with(
        "Expected the operation to permit a delegated person through any agent",
      )
    }),
    it("refuse an independent agent without current sponsors", fn() {
      // Arrange
      let policy = rules() |> allow(itself("scanner"), to: permission(Read))
      let actor = Actor(AsItself("scanner", "lab", []), [])
      let action = Action(Read, "lab", Some("lee"))

      // Act
      let actual = authorize_action(policy, actor, action)

      // Assert
      actual
      |> should
      |> be_equal(Deny("Supply current authority for this organization."))
      |> or_fail_with(
        "Expected the operation to refuse an independent agent without current sponsors",
      )
    }),
    it("refuse a foreign sponsor", fn() {
      // Arrange
      let policy = rules() |> allow(itself("scanner"), to: permission(Read))
      let person = Principal("lee", "other", [])
      let actor = Actor(AsItself("scanner", "lab", [person]), [])
      let action = Action(Read, "lab", Some("lee"))

      // Act
      let actual = authorize_action(policy, actor, action)

      // Assert
      actual
      |> should
      |> be_equal(Deny("Supply current authority for this organization."))
      |> or_fail_with("Expected the operation to refuse a foreign sponsor")
    }),
    it("refuse a sponsor list containing a foreign member", fn() {
      // Arrange
      let policy = rules() |> allow(itself("scanner"), to: permission(Read))
      let person = Principal("lee", "lab", ["editor"])
      let actor =
        Actor(
          AsItself("scanner", "lab", [person, Principal("pat", "other", [])]),
          [],
        )
      let action = Action(Read, "lab", Some("lee"))

      // Act
      let actual = authorize_action(policy, actor, action)

      // Assert
      actual
      |> should
      |> be_equal(Deny("Supply current authority for this organization."))
      |> or_fail_with(
        "Expected the operation to refuse a sponsor list containing a foreign member",
      )
    }),
    it("deny an independent agent in a different organization", fn() {
      // Arrange
      let policy = rules() |> allow(itself("scanner"), to: permission(Read))
      let person = Principal("lee", "lab", ["editor"])
      let actor = Actor(AsItself("scanner", "lab", [person]), [])
      let action = Action(Read, "other", None)

      // Act
      let actual = authorize_action(policy, actor, action)

      // Assert
      actual
      |> should
      |> be_equal(Deny("Supply current authority for this organization."))
      |> or_fail_with(
        "Expected the operation to deny an independent agent in a different organization",
      )
    }),
    it("keep a sponsor role separate from agent permissions", fn() {
      // Arrange
      let policy = rules() |> allow(role("editor"), to: permission(Read))
      let person = Principal("lee", "lab", ["editor"])
      let actor = Actor(AsItself("scanner", "lab", [person]), [])
      let action = Action(Read, "lab", Some("lee"))

      // Act
      let actual = authorize_action(policy, actor, action)

      // Assert
      actual
      |> should
      |> be_equal(Deny("Add an allow rule for this authority and operation."))
      |> or_fail_with(
        "Expected the operation to keep a sponsor role separate from agent permissions",
      )
    }),
    it("permit a named agent on its own authority", fn() {
      // Arrange
      let policy = rules() |> allow(itself("scanner"), to: permission(Read))
      let person = Principal("lee", "lab", ["editor"])
      let actor = Actor(AsItself("scanner", "lab", [person]), [])
      let action = Action(Read, "lab", Some("lee"))

      // Act
      let actual = authorize_action(policy, actor, action)

      // Assert
      actual
      |> should
      |> be_equal(Allow)
      |> or_fail_with(
        "Expected the operation to permit a named agent on its own authority",
      )
    }),
    it("refuse a different independent agent", fn() {
      // Arrange
      let policy = rules() |> allow(itself("scanner"), to: permission(Read))
      let person = Principal("lee", "lab", ["editor"])
      let actor = Actor(AsItself("other", "lab", [person]), [])
      let action = Action(Read, "lab", Some("lee"))

      // Act
      let actual = authorize_action(policy, actor, action)

      // Assert
      actual
      |> should
      |> be_equal(Deny("Add an allow rule for this authority and operation."))
      |> or_fail_with(
        "Expected the operation to refuse a different independent agent",
      )
    }),
    it("refuse a stand-in without an agent path", fn() {
      // Arrange
      let policy =
        rules()
        |> allow(role("editor"), to: permission(Read))
        |> allow(through(role("editor"), "reader"), to: permission(Read))
      let person = Principal("lee", "lab", ["editor"])
      let actor = Actor(StandingInFor(person, GrantId("active")), [])
      let action = Action(Read, "lab", Some("lee"))

      // Act
      let actual = authorize_action(policy, actor, action)

      // Assert
      actual
      |> should
      |> be_equal(Deny("Supply current authority for this organization."))
      |> or_fail_with(
        "Expected the operation to refuse a stand-in without an agent path",
      )
    }),
    it("scope a stand-in to the person’s organization", fn() {
      // Arrange
      let policy =
        rules()
        |> allow(role("editor"), to: permission(Read))
        |> allow(through(role("editor"), "reader"), to: permission(Read))
      let person = Principal("lee", "lab", ["editor"])
      let actor = Actor(StandingInFor(person, GrantId("active")), ["reader"])
      let action = Action(Read, "other", None)

      // Act
      let actual = authorize_action(policy, actor, action)

      // Assert
      actual
      |> should
      |> be_equal(Deny("Supply current authority for this organization."))
      |> or_fail_with(
        "Expected the operation to scope a stand-in to the person’s organization",
      )
    }),
    it("check the principal and delegation of a validated stand-in", fn() {
      // Arrange
      let policy =
        rules()
        |> allow(role("editor"), to: permission(Read))
        |> allow(through(role("editor"), "reader"), to: permission(Read))
      let person = Principal("lee", "lab", ["editor"])
      let actor = Actor(StandingInFor(person, GrantId("active")), ["reader"])
      let action = Action(Read, "lab", Some("lee"))

      // Act
      let actual = authorize_action(policy, actor, action)

      // Assert
      actual
      |> should
      |> be_equal(Allow)
      |> or_fail_with(
        "Expected the operation to check the principal and delegation of a validated stand-in",
      )
    }),
    it("expose the original grant and ordered path to a condition", fn() {
      // Arrange
      let policy =
        rules()
        |> allow(role("editor"), to: permission(Read))
        |> allow(through(role("editor"), "reader"), to: permission(Read))
        |> allow(
          through(anyone(), "helper"),
          to: when(permission(Read), has_delegation),
        )
      let person = Principal("lee", "lab", ["editor"])
      let actor =
        Actor(StandingInFor(person, GrantId("active")), ["reader", "helper"])
      let action = Action(Read, "lab", Some("lee"))

      // Act
      let actual = authorize_action(policy, actor, action)

      // Assert
      actual
      |> should
      |> be_equal(Allow)
      |> or_fail_with(
        "Expected the operation to expose the original grant and ordered path to a condition",
      )
    }),
    it("reject a different grant on the same path", fn() {
      // Arrange
      let policy =
        rules()
        |> allow(role("editor"), to: permission(Read))
        |> allow(through(role("editor"), "reader"), to: permission(Read))
        |> allow(
          through(anyone(), "helper"),
          to: when(permission(Read), has_delegation),
        )
      let person = Principal("lee", "lab", ["editor"])
      let actor =
        Actor(StandingInFor(person, GrantId("other")), ["reader", "helper"])
      let action = Action(Read, "lab", Some("lee"))

      // Act
      let actual = authorize_action(policy, actor, action)

      // Assert
      actual
      |> should
      |> be_equal(Deny(
        "Add an allow rule with through for this agent and operation.",
      ))
      |> or_fail_with(
        "Expected the operation to reject a different grant on the same path",
      )
    }),
    it("deny a guest in the quick example", fn() {
      // Act
      let actual = basic()

      // Assert
      actual
      |> should
      |> be_equal(Deny("An explicit deny rule applies."))
      |> or_fail_with(
        "Expected the operation to deny a guest in the quick example",
      )
    }),
    it("allow a named path in the delegation guide", fn() {
      // Act
      let actual = paths()

      // Assert
      actual
      |> should
      |> be_equal(Allow)
      |> or_fail_with(
        "Expected the operation to allow a named path in the delegation guide",
      )
    }),
    it("check the owner in the condition example", fn() {
      // Act
      let actual = condition()

      // Assert
      actual
      |> should
      |> be_equal(Allow)
      |> or_fail_with(
        "Expected the operation to check the owner in the condition example",
      )
    }),
    it("evaluate the independent agent in the sponsor guide", fn() {
      // Act
      let actual = self()

      // Assert
      actual
      |> should
      |> be_equal(Allow)
      |> or_fail_with(
        "Expected the operation to evaluate the independent agent in the sponsor guide",
      )
    }),
    it("request a reviewer on the matching operation", fn() {
      // Arrange
      let policy =
        rules()
        |> allow(
          anyone(),
          to: add_approval(permission(Read), ask(answered_by: role("reviewer"))),
        )
      let person = Principal("lee", "lab", ["editor"])
      let actor = Actor(ForPerson(person), [])
      let action = Action(Read, "lab", Some("lee"))

      // Act
      let actual = authorize_action(policy, actor, action)

      // Assert
      actual
      |> should
      |> be_equal(Ask(AnsweredBy(role("reviewer"))))
      |> or_fail_with(
        "Expected the operation to request a reviewer on the matching operation",
      )
    }),
    it("keep a review even if a matching allow comes later", fn() {
      // Arrange
      let policy =
        rules()
        |> allow(
          anyone(),
          to: add_approval(permission(Read), ask(answered_by: role("reviewer"))),
        )
        |> allow(role("editor"), to: permission(Read))
      let person = Principal("lee", "lab", ["editor"])
      let actor = Actor(ForPerson(person), [])
      let action = Action(Read, "lab", Some("lee"))

      // Act
      let actual = authorize_action(policy, actor, action)

      // Assert
      actual
      |> should
      |> be_equal(Ask(AnsweredBy(role("reviewer"))))
      |> or_fail_with(
        "Expected the operation to keep a review even if a matching allow comes later",
      )
    }),
    it("keep a review added after an allow", fn() {
      // Arrange
      let policy =
        rules()
        |> allow(anyone(), to: permission(Read))
        |> allow(
          anyone(),
          to: add_approval(permission(Read), ask(answered_by: role("reviewer"))),
        )
      let person = Principal("lee", "lab", ["editor"])
      let actor = Actor(ForPerson(person), [])
      let action = Action(Read, "lab", Some("lee"))

      // Act
      let actual = authorize_action(policy, actor, action)

      // Assert
      actual
      |> should
      |> be_equal(Ask(AnsweredBy(role("reviewer"))))
      |> or_fail_with(
        "Expected the operation to keep a review added after an allow",
      )
    }),
    it("preserve a denial when a review comes later", fn() {
      // Arrange
      let policy =
        rules()
        |> deny(anyone(), to: permission(Read))
        |> allow(
          anyone(),
          to: add_approval(permission(Read), ask(answered_by: role("reviewer"))),
        )
      let person = Principal("lee", "lab", ["editor"])
      let actor = Actor(ForPerson(person), [])
      let action = Action(Read, "lab", Some("lee"))

      // Act
      let actual = authorize_action(policy, actor, action)

      // Assert
      actual
      |> should
      |> be_equal(Deny("An explicit deny rule applies."))
      |> or_fail_with(
        "Expected the operation to preserve a denial when a review comes later",
      )
    }),
    it("honor a denial added after review", fn() {
      // Arrange
      let policy =
        rules()
        |> allow(
          anyone(),
          to: add_approval(permission(Read), ask(answered_by: role("reviewer"))),
        )
        |> deny(anyone(), to: permission(Read))
      let person = Principal("lee", "lab", ["editor"])
      let actor = Actor(ForPerson(person), [])
      let action = Action(Read, "lab", Some("lee"))

      // Act
      let actual = authorize_action(policy, actor, action)

      // Assert
      actual
      |> should
      |> be_equal(Deny("An explicit deny rule applies."))
      |> or_fail_with(
        "Expected the operation to honor a denial added after review",
      )
    }),
    it("keep both policy and reviewer bindings in one permission", fn() {
      // Arrange
      let policy =
        rules()
        |> allow(
          anyone(),
          to: add_approval(
            add_approval(permission(Read), ask(answered_by: role("reviewer"))),
            create_review_requirement(policy: ReviewPolicyRef("audit", "v1")),
          ),
        )
      let person = Principal("lee", "lab", ["editor"])
      let actor = Actor(ForPerson(person), [])
      let action = Action(Read, "lab", Some("lee"))

      // Act
      let actual = authorize_action(policy, actor, action)

      // Assert
      actual
      |> should
      |> be_equal(
        Ask(Outstanding(
          AnsweredBy(role("reviewer")),
          ByPolicy(ReviewPolicyRef("audit", "v1")),
        )),
      )
      |> or_fail_with(
        "Expected the operation to keep both policy and reviewer bindings in one permission",
      )
    }),
    it("retain overlapping review bindings for the harness", fn() {
      // Arrange
      let policy =
        rules()
        |> allow(
          anyone(),
          to: add_approval(permission(Read), ask(answered_by: role("reviewer"))),
        )
        |> allow(
          role("editor"),
          to: add_approval(
            permission(Read),
            create_review_requirement(policy: ReviewPolicyRef("audit", "v1")),
          ),
        )
      let person = Principal("lee", "lab", ["editor"])
      let actor = Actor(ForPerson(person), [])
      let action = Action(Read, "lab", Some("lee"))

      // Act
      let actual = authorize_action(policy, actor, action)

      // Assert
      actual
      |> should
      |> be_equal(
        Ask(Outstanding(
          AnsweredBy(role("reviewer")),
          ByPolicy(ReviewPolicyRef("audit", "v1")),
        )),
      )
      |> or_fail_with(
        "Expected the operation to retain overlapping review bindings for the harness",
      )
    }),
    it("preserve personal review on a permitted delegation", fn() {
      // Arrange
      let policy =
        rules()
        |> allow(
          anyone(),
          to: add_approval(permission(Read), ask(answered_by: role("reviewer"))),
        )
        |> allow(through(anyone(), "reader"), to: permission(Read))
      let person = Principal("lee", "lab", ["editor"])
      let actor = Actor(ForPerson(person), ["reader"])
      let action = Action(Read, "lab", Some("lee"))

      // Act
      let actual = authorize_action(policy, actor, action)

      // Assert
      actual
      |> should
      |> be_equal(Ask(AnsweredBy(role("reviewer"))))
      |> or_fail_with(
        "Expected the operation to preserve personal review on a permitted delegation",
      )
    }),
    it("preserve a delegation review alongside a personal review", fn() {
      // Arrange
      let policy =
        rules()
        |> allow(
          anyone(),
          to: add_approval(permission(Read), ask(answered_by: role("reviewer"))),
        )
        |> allow(
          through(anyone(), "reader"),
          to: add_approval(
            permission(Read),
            create_review_requirement(policy: ReviewPolicyRef("audit", "v1")),
          ),
        )
      let person = Principal("lee", "lab", ["editor"])
      let actor = Actor(ForPerson(person), ["reader"])
      let action = Action(Read, "lab", Some("lee"))

      // Act
      let actual = authorize_action(policy, actor, action)

      // Assert
      actual
      |> should
      |> be_equal(
        Ask(Outstanding(
          AnsweredBy(role("reviewer")),
          ByPolicy(ReviewPolicyRef("audit", "v1")),
        )),
      )
      |> or_fail_with(
        "Expected the operation to preserve a delegation review alongside a personal review",
      )
    }),
    it("let a denied delegation override personal review", fn() {
      // Arrange
      let policy =
        rules()
        |> allow(
          anyone(),
          to: add_approval(permission(Read), ask(answered_by: role("reviewer"))),
        )
        |> deny(through(anyone(), "reader"), to: permission(Read))
      let person = Principal("lee", "lab", ["editor"])
      let actor = Actor(ForPerson(person), ["reader"])
      let action = Action(Read, "lab", Some("lee"))

      // Act
      let actual = authorize_action(policy, actor, action)

      // Assert
      actual
      |> should
      |> be_equal(Deny("An explicit deny rule applies."))
      |> or_fail_with(
        "Expected the operation to let a denied delegation override personal review",
      )
    }),
    it("reject a missing delegation despite a pending personal review", fn() {
      // Arrange
      let policy =
        rules()
        |> allow(
          anyone(),
          to: add_approval(permission(Read), ask(answered_by: role("reviewer"))),
        )
      let person = Principal("lee", "lab", ["editor"])
      let actor = Actor(ForPerson(person), ["reader"])
      let action = Action(Read, "lab", Some("lee"))

      // Act
      let actual = authorize_action(policy, actor, action)

      // Assert
      actual
      |> should
      |> be_equal(Deny(
        "Add an allow rule with through for this agent and operation.",
      ))
      |> or_fail_with(
        "Expected the operation to reject a missing delegation despite a pending personal review",
      )
    }),
    it("return the exact version of the registered policy", fn() {
      // Arrange
      let policy =
        rules()
        |> allow(
          anyone(),
          to: add_approval(
            permission(Read),
            create_review_requirement(policy: ReviewPolicyRef("audit", "v1")),
          ),
        )
      let person = Principal("lee", "lab", ["editor"])
      let actor = Actor(ForPerson(person), [])
      let action = Action(Read, "lab", Some("lee"))

      // Act
      let actual = authorize_action(policy, actor, action)

      // Assert
      actual
      |> should
      |> be_equal(Ask(ByPolicy(ReviewPolicyRef("audit", "v1"))))
      |> or_fail_with(
        "Expected the operation to return the exact version of the registered policy",
      )
    }),
    it("carry the role matcher in the guide example", fn() {
      // Act
      let actual = review()

      // Assert
      actual
      |> should
      |> be_equal(Ask(AnsweredBy(role("reviewer"))))
      |> or_fail_with(
        "Expected the operation to carry the role matcher in the guide example",
      )
    }),
    it("use the version supplied by the policy example", fn() {
      // Act
      let actual = policy()

      // Assert
      actual
      |> should
      |> be_equal(ByPolicy(ReviewPolicyRef("editorial", "v2")))
      |> or_fail_with(
        "Expected the operation to use the version supplied by the policy example",
      )
    }),
  ])
}

fn has_delegation(actor: Actor, _action: Action(Operation)) -> Bool {
  case actor {
    Actor(StandingInFor(_, GrantId("active")), ["reader", "helper"]) -> True
    _ -> False
  }
}

fn is_guest(actor: Actor, _action: Action(Operation)) -> Bool {
  actor.through == ["guest"]
}

fn is_member(_actor: Actor, action: Action(Operation)) -> Bool {
  action.organization == "lab"
}
