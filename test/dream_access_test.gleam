//// Exercise authorization only through the public interface.

import dream_access.{
  type Action, type Actor, type AgentRef, type AudienceAccess, type Matcher,
  type Principal, type ReaderAccess, type ReviewPolicyRef, type RuleFault,
  type RuleNames, type Rules, type Verdict, Action, Actor, AgentBindingChanged,
  AllRows, Allow, AmbiguousReference, AnsweredBy, AsItself, Ask, AsksFirst,
  AuditRecord, ByPolicy, CodeOnlyCondition, Combined, DefaultReview, Deny,
  ForPerson, FullAccess, GrantId, Inherits, InvalidAgentId, InvalidRuleJson,
  InvalidRuleShape, InvalidScope, MatchedRule, MatcherName, NeedsRule, NoAccess,
  NoAudience, OperationName, Outstanding, OwnAccess, OwnedRows, Principal,
  Queryable, RequiresItem, ReviewPolicyRef, SharedAccess, StandingInFor,
  UnknownApproval, UnknownEffect, UnknownMode, UnknownReference, Unmatched,
  UnregisteredPolicy, UnregisteredValue, add_approval, add_review_policy,
  add_rule_entries, allow, anyone, ask, authorize_access, authorize_action,
  authorize_audience, authorize_with_audit, create_agent_ref,
  create_any_agent_matcher, create_review_requirement, create_rule_names, deny,
  deserialize_rules, directly, get_agent_default, get_agent_id, itself, owner,
  permission, role, rules, serialize_rules, set_agent_default, through,
  validate_access, when,
}
import dream_access/testing_test
import dream_errors.{type Error, Invalid}
import dream_test/coverage.{json_path, minimum_percent, show_missing}
import dream_test/matchers.{be_equal, or_fail_with, should}
import dream_test/reporters/bdd
import dream_test/runner.{exit_on_failure, results_reporters, run}
import dream_test/suite.{type TestSuite}
import dream_test/unit.{describe, it}
import dream_uuid.{WrongLength, from_bit_array, namespace_oid, namespace_url}
import gleam/dynamic/decode.{DecodeError}
import gleam/json.{UnableToDecode, UnexpectedEndOfInput}
import gleam/list.{all, any, contains, fold}
import gleam/option.{None, Some}
import gleam/result.{map, try}
import snippets/apply_saved_entries.{apply_saved_entries}
import snippets/audience.{audience}
import snippets/audit.{audit}
import snippets/basic.{basic}
import snippets/condition.{condition}
import snippets/delegation.{delegation}
import snippets/explicit_delegation.{explicit_delegation}
import snippets/identity.{identity}
import snippets/paths.{paths}
import snippets/policy.{policy}
import snippets/queryable.{queryable}
import snippets/reload.{reload}
import snippets/review.{review}
import snippets/saved.{saved}
import snippets/scope.{scope}
import snippets/self.{self}
import snippets/versions.{versions}

type Visibility {
  Visible
  Hidden
}

type Operation {
  Read
  Edit
  Remove
}

pub fn main() {
  runner.new([
    tests(),
    mode_tests(),
    access_tests(),
    saved_tests(),
    audience_tests(),
    version_tests(),
    audit_tests(),
    identity_tests(),
    explicit_tests(),
    testing_test.tests(),
  ])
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
      let actor = Actor(ForPerson(person), [reader_ref()])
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
      let actor = Actor(ForPerson(person), [reader_ref()])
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
        |> allow(through(role("editor"), reader_ref()), to: permission(Read))
      let person = Principal("lee", "lab", ["editor"])
      let actor = Actor(ForPerson(person), [reader_ref()])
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
        |> allow(through(role("editor"), reader_ref()), to: permission(Read))
      let person = Principal("lee", "lab", ["editor"])
      let actor = Actor(ForPerson(person), [writer_ref()])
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
        rules() |> allow(through(anyone(), reader_ref()), to: permission(Read))
      let person = Principal("lee", "lab", ["editor"])
      let actor = Actor(ForPerson(person), [reader_ref()])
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
        |> allow(through(role("editor"), reader_ref()), to: permission(Read))
        |> deny(role("editor"), to: permission(Read))
      let person = Principal("lee", "lab", ["editor"])
      let actor = Actor(ForPerson(person), [reader_ref()])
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
        |> allow(through(role("editor"), reader_ref()), to: permission(Read))
        |> allow(through(anyone(), helper_ref()), to: permission(Read))
        |> deny(through(anyone(), helper_ref()), to: permission(Read))
      let person = Principal("lee", "lab", ["editor"])
      let actor = Actor(ForPerson(person), [reader_ref(), helper_ref()])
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
        |> allow(through(role("editor"), reader_ref()), to: permission(Read))
      let person = Principal("lee", "lab", ["editor"])
      let actor = Actor(ForPerson(person), [helper_ref(), reader_ref()])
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
        |> allow(through(role("editor"), reader_ref()), to: permission(Read))
        |> allow(through(anyone(), helper_ref()), to: permission(Read))
      let person = Principal("lee", "lab", ["editor"])
      let actor = Actor(ForPerson(person), [reader_ref(), helper_ref()])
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
      let actor = Actor(ForPerson(person), [reader_ref()])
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
      let policy = rules() |> allow(itself(scanner_ref()), to: permission(Read))
      let actor = Actor(AsItself(scanner_ref(), "lab", []), [])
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
      let policy = rules() |> allow(itself(scanner_ref()), to: permission(Read))
      let person = Principal("lee", "other", [])
      let actor = Actor(AsItself(scanner_ref(), "lab", [person]), [])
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
      let policy = rules() |> allow(itself(scanner_ref()), to: permission(Read))
      let person = Principal("lee", "lab", ["editor"])
      let actor =
        Actor(
          AsItself(scanner_ref(), "lab", [person, Principal("pat", "other", [])]),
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
      let policy = rules() |> allow(itself(scanner_ref()), to: permission(Read))
      let person = Principal("lee", "lab", ["editor"])
      let actor = Actor(AsItself(scanner_ref(), "lab", [person]), [])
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
      let actor = Actor(AsItself(scanner_ref(), "lab", [person]), [])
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
      let policy = rules() |> allow(itself(scanner_ref()), to: permission(Read))
      let person = Principal("lee", "lab", ["editor"])
      let actor = Actor(AsItself(scanner_ref(), "lab", [person]), [])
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
      let policy = rules() |> allow(itself(scanner_ref()), to: permission(Read))
      let person = Principal("lee", "lab", ["editor"])
      let actor = Actor(AsItself(other_ref(), "lab", [person]), [])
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
        |> allow(through(role("editor"), reader_ref()), to: permission(Read))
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
        |> allow(through(role("editor"), reader_ref()), to: permission(Read))
      let person = Principal("lee", "lab", ["editor"])
      let actor =
        Actor(StandingInFor(person, GrantId("active")), [reader_ref()])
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
        |> allow(through(role("editor"), reader_ref()), to: permission(Read))
      let person = Principal("lee", "lab", ["editor"])
      let actor =
        Actor(StandingInFor(person, GrantId("active")), [reader_ref()])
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
        |> allow(through(role("editor"), reader_ref()), to: permission(Read))
        |> allow(
          through(anyone(), helper_ref()),
          to: when(permission(Read), has_delegation),
        )
      let person = Principal("lee", "lab", ["editor"])
      let actor =
        Actor(StandingInFor(person, GrantId("active")), [
          reader_ref(),
          helper_ref(),
        ])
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
        |> allow(through(role("editor"), reader_ref()), to: permission(Read))
        |> allow(
          through(anyone(), helper_ref()),
          to: when(permission(Read), has_delegation),
        )
      let person = Principal("lee", "lab", ["editor"])
      let actor =
        Actor(StandingInFor(person, GrantId("other")), [
          reader_ref(),
          helper_ref(),
        ])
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
        |> allow(through(anyone(), reader_ref()), to: permission(Read))
      let person = Principal("lee", "lab", ["editor"])
      let actor = Actor(ForPerson(person), [reader_ref()])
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
          through(anyone(), reader_ref()),
          to: add_approval(
            permission(Read),
            create_review_requirement(policy: ReviewPolicyRef("audit", "v1")),
          ),
        )
      let person = Principal("lee", "lab", ["editor"])
      let actor = Actor(ForPerson(person), [reader_ref()])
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
        |> deny(through(anyone(), reader_ref()), to: permission(Read))
      let person = Principal("lee", "lab", ["editor"])
      let actor = Actor(ForPerson(person), [reader_ref()])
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
      let actor = Actor(ForPerson(person), [reader_ref()])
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

fn mode_tests() -> TestSuite {
  describe("Agent authority modes", [
    it(
      "keep a failed condition on a catch-all agent permission from inheriting",
      fn() {
        // Arrange
        let policy =
          rules()
          |> allow(role("editor"), to: permission(Read))
          |> set_agent_default(Inherits)
          |> allow(
            create_any_agent_matcher(anyone()),
            to: when(permission(Read), is_guest),
          )
        let person = Principal("lee", "lab", ["editor"])
        let actor = Actor(ForPerson(person), [reader_ref()])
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
          "Expected the operation to keep a failed condition on a catch-all agent permission from inheriting",
        )
      },
    ),
    it("permit an explicit delegation backed by a direct-only rule", fn() {
      // Arrange
      let policy =
        rules()
        |> allow(directly(role("editor")), to: permission(Read))
        |> set_agent_default(Inherits)
        |> allow(through(role("editor"), reader_ref()), to: permission(Read))
      let person = Principal("lee", "lab", ["editor"])
      let actor = Actor(ForPerson(person), [reader_ref()])
      let action = Action(Read, "lab", Some("lee"))

      // Act
      let actual = authorize_action(policy, actor, action)

      // Assert
      actual
      |> should
      |> be_equal(Allow)
      |> or_fail_with(
        "Expected the operation to permit an explicit delegation backed by a direct-only rule",
      )
    }),
    it(
      "preserve a delegated condition on a personal deny despite a named allow",
      fn() {
        // Arrange
        let policy =
          rules()
          |> allow(role("editor"), to: permission(Read))
          |> set_agent_default(Inherits)
          |> deny(anyone(), to: when(permission(Read), is_guest))
          |> allow(through(anyone(), guest_ref()), to: permission(Read))
        let person = Principal("lee", "lab", ["editor"])
        let actor = Actor(ForPerson(person), [guest_ref()])
        let action = Action(Read, "lab", Some("lee"))

        // Act
        let actual = authorize_action(policy, actor, action)

        // Assert
        actual
        |> should
        |> be_equal(Deny("An explicit deny rule applies."))
        |> or_fail_with(
          "Expected the operation to preserve a delegated condition on a personal deny despite a named allow",
        )
      },
    ),
    it("retain a conditional review alongside a named allow", fn() {
      // Arrange
      let policy =
        rules()
        |> allow(role("editor"), to: permission(Read))
        |> set_agent_default(Inherits)
        |> allow(
          anyone(),
          to: when(
            add_approval(permission(Read), ask(answered_by: role("reviewer"))),
            is_guest,
          ),
        )
        |> allow(through(anyone(), guest_ref()), to: permission(Read))
      let person = Principal("lee", "lab", ["editor"])
      let actor = Actor(ForPerson(person), [guest_ref()])
      let action = Action(Read, "lab", Some("lee"))

      // Act
      let actual = authorize_action(policy, actor, action)

      // Assert
      actual
      |> should
      |> be_equal(Ask(AnsweredBy(role("reviewer"))))
      |> or_fail_with(
        "Expected the operation to retain a conditional review alongside a named allow",
      )
    }),
    it("keep an agent scoped to its declared role under inheritance", fn() {
      // Arrange
      let policy =
        rules()
        |> allow(role("editor"), to: permission(Read))
        |> set_agent_default(Inherits)
        |> allow(through(role("manager"), reader_ref()), to: permission(Read))
      let person = Principal("lee", "lab", ["editor"])
      let actor = Actor(ForPerson(person), [reader_ref()])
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
        "Expected the operation to keep an agent scoped to its declared role under inheritance",
      )
    }),
    it("preserve inherited access for other operations on a named agent", fn() {
      // Arrange
      let policy =
        rules()
        |> allow(role("editor"), to: permission(Read))
        |> set_agent_default(Inherits)
        |> allow(through(role("manager"), reader_ref()), to: permission(Edit))
      let person = Principal("lee", "lab", ["editor"])
      let actor = Actor(ForPerson(person), [reader_ref()])
      let action = Action(Read, "lab", Some("lee"))

      // Act
      let actual = authorize_action(policy, actor, action)

      // Assert
      actual
      |> should
      |> be_equal(Allow)
      |> or_fail_with(
        "Expected the operation to preserve inherited access for other operations on a named agent",
      )
    }),
    it("preserve personal review alongside review first mode", fn() {
      // Arrange
      let policy =
        rules()
        |> allow(
          anyone(),
          to: add_approval(permission(Read), ask(answered_by: role("editor"))),
        )
        |> set_agent_default(AsksFirst(role("reviewer")))
      let person = Principal("lee", "lab", ["editor"])
      let actor = Actor(ForPerson(person), [reader_ref()])
      let action = Action(Read, "lab", Some("lee"))

      // Act
      let actual = authorize_action(policy, actor, action)

      // Assert
      actual
      |> should
      |> be_equal(
        Ask(Outstanding(
          AnsweredBy(role("editor")),
          AnsweredBy(role("reviewer")),
        )),
      )
      |> or_fail_with(
        "Expected the operation to preserve personal review alongside review first mode",
      )
    }),
    it("require a rule when no mode was selected", fn() {
      // Act
      let actual = get_agent_default(rules())

      // Assert
      actual
      |> should
      |> be_equal(NeedsRule)
      |> or_fail_with(
        "Expected the operation to require a rule when no mode was selected",
      )
    }),
    it("keep review mode while applying both types of rule", fn() {
      // Arrange
      let policy =
        rules()
        |> allow(role("editor"), to: permission(Read))
        |> set_agent_default(AsksFirst(role("reviewer")))
        |> deny(role("guest"), to: permission(Read))

      // Act
      let actual = get_agent_default(policy)

      // Assert
      actual
      |> should
      |> be_equal(AsksFirst(role("reviewer")))
      |> or_fail_with(
        "Expected the operation to keep review mode while applying both types of rule",
      )
    }),
    it("restore the saved reviewer binding on a fresh rule list", fn() {
      // Arrange
      let saved =
        rules()
        |> allow(role("editor"), to: permission(Read))
        |> set_agent_default(AsksFirst(role("reviewer")))
      let policy =
        rules()
        |> set_agent_default(get_agent_default(saved))
        |> allow(role("editor"), to: permission(Read))
      let person = Principal("lee", "lab", ["editor"])
      let actor = Actor(ForPerson(person), [reader_ref()])
      let action = Action(Read, "lab", None)

      // Act
      let actual = authorize_action(policy, actor, action)

      // Assert
      actual
      |> should
      |> be_equal(Ask(AnsweredBy(role("reviewer"))))
      |> or_fail_with(
        "Expected the operation to restore the saved reviewer binding on a fresh rule list",
      )
    }),
    it("refuse an unnamed agent when an explicit rule is required", fn() {
      // Arrange
      let policy =
        rules()
        |> allow(role("editor"), to: permission(Read))
        |> set_agent_default(Inherits)
        |> set_agent_default(NeedsRule)
      let person = Principal("lee", "lab", ["editor"])
      let actor = Actor(ForPerson(person), [reader_ref()])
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
        "Expected the operation to refuse an unnamed agent when an explicit rule is required",
      )
    }),
    it("inherit personal permission for the same actor and action", fn() {
      // Arrange
      let policy =
        rules()
        |> allow(role("editor"), to: permission(Read))
        |> set_agent_default(Inherits)
      let person = Principal("lee", "lab", ["editor"])
      let actor = Actor(ForPerson(person), [reader_ref()])
      let action = Action(Read, "lab", Some("lee"))

      // Act
      let actual = authorize_action(policy, actor, action)

      // Assert
      actual
      |> should
      |> be_equal(Allow)
      |> or_fail_with(
        "Expected the operation to inherit personal permission for the same actor and action",
      )
    }),
    it("ask the selected reviewer for the same actor and action", fn() {
      // Arrange
      let policy =
        rules()
        |> allow(role("editor"), to: permission(Read))
        |> set_agent_default(AsksFirst(role("reviewer")))
      let person = Principal("lee", "lab", ["editor"])
      let actor = Actor(ForPerson(person), [reader_ref()])
      let action = Action(Read, "lab", Some("lee"))

      // Act
      let actual = authorize_action(policy, actor, action)

      // Assert
      actual
      |> should
      |> be_equal(Ask(AnsweredBy(role("reviewer"))))
      |> or_fail_with(
        "Expected the operation to ask the selected reviewer for the same actor and action",
      )
    }),
    it("honor explicit agent permission before the fallback", fn() {
      // Arrange
      let policy =
        rules()
        |> allow(role("editor"), to: permission(Read))
        |> set_agent_default(AsksFirst(role("reviewer")))
        |> allow(through(role("editor"), reader_ref()), to: permission(Read))
      let person = Principal("lee", "lab", ["editor"])
      let actor = Actor(ForPerson(person), [reader_ref()])
      let action = Action(Read, "lab", Some("lee"))

      // Act
      let actual = authorize_action(policy, actor, action)

      // Assert
      actual
      |> should
      |> be_equal(Allow)
      |> or_fail_with(
        "Expected the operation to honor explicit agent permission before the fallback",
      )
    }),
    it("deny an explicitly forbidden agent under inheritance", fn() {
      // Arrange
      let policy =
        rules()
        |> allow(role("editor"), to: permission(Read))
        |> set_agent_default(Inherits)
        |> deny(through(anyone(), reader_ref()), to: permission(Read))
      let person = Principal("lee", "lab", ["editor"])
      let actor = Actor(ForPerson(person), [reader_ref()])
      let action = Action(Read, "lab", Some("lee"))

      // Act
      let actual = authorize_action(policy, actor, action)

      // Assert
      actual
      |> should
      |> be_equal(Deny("An explicit deny rule applies."))
      |> or_fail_with(
        "Expected the operation to deny an explicitly forbidden agent under inheritance",
      )
    }),
    it("deny an explicitly forbidden agent before review", fn() {
      // Arrange
      let policy =
        rules()
        |> allow(role("editor"), to: permission(Read))
        |> set_agent_default(AsksFirst(role("reviewer")))
        |> deny(through(anyone(), reader_ref()), to: permission(Read))
      let person = Principal("lee", "lab", ["editor"])
      let actor = Actor(ForPerson(person), [reader_ref()])
      let action = Action(Read, "lab", Some("lee"))

      // Act
      let actual = authorize_action(policy, actor, action)

      // Assert
      actual
      |> should
      |> be_equal(Deny("An explicit deny rule applies."))
      |> or_fail_with(
        "Expected the operation to deny an explicitly forbidden agent before review",
      )
    }),
    it("refuse review when the principal lacks permission", fn() {
      // Arrange
      let policy =
        rules()
        |> allow(role("editor"), to: permission(Read))
        |> set_agent_default(AsksFirst(role("reviewer")))
      let person = Principal("lee", "lab", [])
      let actor = Actor(ForPerson(person), [reader_ref()])
      let action = Action(Read, "lab", Some("lee"))

      // Act
      let actual = authorize_action(policy, actor, action)

      // Assert
      actual
      |> should
      |> be_equal(Deny("Add an allow rule for this authority and operation."))
      |> or_fail_with(
        "Expected the operation to refuse review when the principal lacks permission",
      )
    }),
    it("refuse inheritance when the principal lacks permission", fn() {
      // Arrange
      let policy =
        rules()
        |> allow(role("editor"), to: permission(Read))
        |> set_agent_default(Inherits)
      let person = Principal("lee", "lab", [])
      let actor = Actor(ForPerson(person), [reader_ref()])
      let action = Action(Read, "lab", Some("lee"))

      // Act
      let actual = authorize_action(policy, actor, action)

      // Assert
      actual
      |> should
      |> be_equal(Deny("Add an allow rule for this authority and operation."))
      |> or_fail_with(
        "Expected the operation to refuse inheritance when the principal lacks permission",
      )
    }),
    it("keep a direct permission direct under inheritance", fn() {
      // Arrange
      let policy =
        rules()
        |> allow(directly(role("editor")), to: permission(Read))
        |> set_agent_default(Inherits)
      let person = Principal("lee", "lab", ["editor"])
      let actor = Actor(ForPerson(person), [reader_ref()])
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
        "Expected the operation to keep a direct permission direct under inheritance",
      )
    }),
    it("respect a permission limited to a person under review mode", fn() {
      // Arrange
      let policy =
        rules()
        |> allow(directly(role("editor")), to: permission(Read))
        |> set_agent_default(AsksFirst(role("reviewer")))
      let person = Principal("lee", "lab", ["editor"])
      let actor = Actor(ForPerson(person), [reader_ref()])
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
        "Expected the operation to respect a permission limited to a person under review mode",
      )
    }),
    it("protect a principal denial under inheritance", fn() {
      // Arrange
      let policy =
        rules()
        |> allow(role("editor"), to: permission(Read))
        |> set_agent_default(Inherits)
        |> deny(role("editor"), to: permission(Read))
      let person = Principal("lee", "lab", ["editor"])
      let actor = Actor(ForPerson(person), [reader_ref()])
      let action = Action(Read, "lab", Some("lee"))

      // Act
      let actual = authorize_action(policy, actor, action)

      // Assert
      actual
      |> should
      |> be_equal(Deny("An explicit deny rule applies."))
      |> or_fail_with(
        "Expected the operation to protect a principal denial under inheritance",
      )
    }),
    it("never permit a sponsored agent as its sponsor", fn() {
      // Arrange
      let policy =
        rules()
        |> allow(role("editor"), to: permission(Read))
        |> set_agent_default(Inherits)
      let person = Principal("lee", "lab", ["editor"])
      let actor = Actor(AsItself(scanner_ref(), "lab", [person]), [])
      let action = Action(Read, "lab", Some("lee"))

      // Act
      let actual = authorize_action(policy, actor, action)

      // Assert
      actual
      |> should
      |> be_equal(Deny("Add an allow rule for this authority and operation."))
      |> or_fail_with(
        "Expected the operation to never permit a sponsored agent as its sponsor",
      )
    }),
    it("never offer sponsor review as personal delegation", fn() {
      // Arrange
      let policy =
        rules()
        |> allow(role("editor"), to: permission(Read))
        |> set_agent_default(AsksFirst(role("reviewer")))
      let person = Principal("lee", "lab", ["editor"])
      let actor = Actor(AsItself(scanner_ref(), "lab", [person]), [])
      let action = Action(Read, "lab", Some("lee"))

      // Act
      let actual = authorize_action(policy, actor, action)

      // Assert
      actual
      |> should
      |> be_equal(Deny("Add an allow rule for this authority and operation."))
      |> or_fail_with(
        "Expected the operation to never offer sponsor review as personal delegation",
      )
    }),
    it("check every link when inheriting through a helper", fn() {
      // Arrange
      let policy =
        rules()
        |> allow(role("editor"), to: permission(Read))
        |> set_agent_default(Inherits)
        |> deny(through(anyone(), helper_ref()), to: permission(Read))
      let person = Principal("lee", "lab", ["editor"])
      let actor = Actor(ForPerson(person), [reader_ref(), helper_ref()])
      let action = Action(Read, "lab", Some("lee"))

      // Act
      let actual = authorize_action(policy, actor, action)

      // Assert
      actual
      |> should
      |> be_equal(Deny("An explicit deny rule applies."))
      |> or_fail_with(
        "Expected the operation to check every link when inheriting through a helper",
      )
    }),
    it("preserve a principal review when inheriting", fn() {
      // Arrange
      let policy =
        rules()
        |> allow(
          anyone(),
          to: add_approval(permission(Read), ask(answered_by: role("editor"))),
        )
        |> set_agent_default(Inherits)
      let person = Principal("lee", "lab", ["editor"])
      let actor = Actor(ForPerson(person), [reader_ref()])
      let action = Action(Read, "lab", Some("lee"))

      // Act
      let actual = authorize_action(policy, actor, action)

      // Assert
      actual
      |> should
      |> be_equal(Ask(AnsweredBy(role("editor"))))
      |> or_fail_with(
        "Expected the operation to preserve a principal review when inheriting",
      )
    }),
    it("keep a path-specific review on an inherited action", fn() {
      // Arrange
      let policy =
        rules()
        |> allow(role("editor"), to: permission(Read))
        |> set_agent_default(Inherits)
        |> allow(
          anyone(),
          to: when(
            add_approval(permission(Read), ask(answered_by: role("reviewer"))),
            is_guest,
          ),
        )
      let person = Principal("lee", "lab", ["editor"])
      let actor = Actor(ForPerson(person), [guest_ref()])
      let action = Action(Read, "lab", Some("lee"))

      // Act
      let actual = authorize_action(policy, actor, action)

      // Assert
      actual
      |> should
      |> be_equal(Ask(AnsweredBy(role("reviewer"))))
      |> or_fail_with(
        "Expected the operation to keep a path-specific review on an inherited action",
      )
    }),
    it("preserve the requested role on a stand-in review", fn() {
      // Arrange
      let policy =
        rules()
        |> allow(role("editor"), to: permission(Read))
        |> set_agent_default(AsksFirst(role("reviewer")))
      let person = Principal("lee", "lab", ["editor"])
      let actor =
        Actor(StandingInFor(person, GrantId("active")), [reader_ref()])
      let action = Action(Read, "lab", Some("lee"))

      // Act
      let actual = authorize_action(policy, actor, action)

      // Assert
      actual
      |> should
      |> be_equal(Ask(AnsweredBy(role("reviewer"))))
      |> or_fail_with(
        "Expected the operation to preserve the requested role on a stand-in review",
      )
    }),
    it("honor a personal rule denied by a delegated condition", fn() {
      // Arrange
      let policy =
        rules()
        |> allow(role("editor"), to: permission(Read))
        |> set_agent_default(Inherits)
        |> deny(anyone(), to: when(permission(Read), is_guest))
      let person = Principal("lee", "lab", ["editor"])
      let actor = Actor(ForPerson(person), [guest_ref()])
      let action = Action(Read, "lab", Some("lee"))

      // Act
      let actual = authorize_action(policy, actor, action)

      // Assert
      actual
      |> should
      |> be_equal(Deny("An explicit deny rule applies."))
      |> or_fail_with(
        "Expected the operation to honor a personal rule denied by a delegated condition",
      )
    }),
    it("never inherit around a failed condition on the named agent", fn() {
      // Arrange
      let policy =
        rules()
        |> allow(role("editor"), to: permission(Read))
        |> set_agent_default(Inherits)
        |> allow(
          through(anyone(), reader_ref()),
          to: when(permission(Read), is_guest),
        )
      let person = Principal("lee", "lab", ["editor"])
      let actor = Actor(ForPerson(person), [reader_ref()])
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
        "Expected the operation to never inherit around a failed condition on the named agent",
      )
    }),
    it("allow an unrelated unnamed agent when another is denied", fn() {
      // Arrange
      let policy =
        rules()
        |> allow(role("editor"), to: permission(Read))
        |> set_agent_default(Inherits)
        |> deny(through(anyone(), reader_ref()), to: permission(Read))
      let person = Principal("lee", "lab", ["editor"])
      let actor = Actor(ForPerson(person), [other_ref()])
      let action = Action(Read, "lab", Some("lee"))

      // Act
      let actual = authorize_action(policy, actor, action)

      // Assert
      actual
      |> should
      |> be_equal(Allow)
      |> or_fail_with(
        "Expected the operation to allow an unrelated unnamed agent when another is denied",
      )
    }),
    it("retain the organization boundary when inheriting", fn() {
      // Arrange
      let policy =
        rules()
        |> allow(role("editor"), to: permission(Read))
        |> set_agent_default(Inherits)
      let person = Principal("lee", "lab", ["editor"])
      let actor = Actor(ForPerson(person), [reader_ref()])
      let action = Action(Read, "other", None)

      // Act
      let actual = authorize_action(policy, actor, action)

      // Assert
      actual
      |> should
      |> be_equal(Deny("Supply current authority for this organization."))
      |> or_fail_with(
        "Expected the operation to retain the organization boundary when inheriting",
      )
    }),
    it("keep the owner check under inheritance", fn() {
      // Arrange
      let policy =
        rules()
        |> allow(owner(), to: permission(Read))
        |> set_agent_default(Inherits)
      let person = Principal("lee", "lab", ["editor"])
      let actor = Actor(ForPerson(person), [reader_ref()])
      let action = Action(Read, "lab", Some("lee"))

      // Act
      let actual = authorize_action(policy, actor, action)

      // Assert
      actual
      |> should
      |> be_equal(Allow)
      |> or_fail_with(
        "Expected the operation to keep the owner check under inheritance",
      )
    }),
    it("never inherit access to another owner", fn() {
      // Arrange
      let policy =
        rules()
        |> allow(owner(), to: permission(Read))
        |> set_agent_default(Inherits)
      let person = Principal("lee", "lab", ["editor"])
      let actor = Actor(ForPerson(person), [reader_ref()])
      let action = Action(Read, "lab", Some("another"))

      // Act
      let actual = authorize_action(policy, actor, action)

      // Assert
      actual
      |> should
      |> be_equal(Deny("Add an allow rule for this authority and operation."))
      |> or_fail_with(
        "Expected the operation to never inherit access to another owner",
      )
    }),
    it("use the guide reviewer for an unnamed delegation", fn() {
      // Act
      let actual = delegation()

      // Assert
      actual
      |> should
      |> be_equal(Ask(AnsweredBy(role("reviewer"))))
      |> or_fail_with(
        "Expected the operation to use the guide reviewer for an unnamed delegation",
      )
    }),
    it("read the inherited mode from the rebuilt rule list", fn() {
      // Act
      let actual = get_agent_default(reload())

      // Assert
      actual
      |> should
      |> be_equal(Inherits)
      |> or_fail_with(
        "Expected the operation to read the inherited mode from the rebuilt rule list",
      )
    }),
  ])
}

fn has_delegation(actor: Actor, _action: Action(Operation)) -> Bool {
  case actor {
    Actor(StandingInFor(_, GrantId("active")), path) ->
      path == [reader_ref(), helper_ref()]
    _ -> False
  }
}

fn is_guest(actor: Actor, _action: Action(Operation)) -> Bool {
  actor.through == [guest_ref()]
}

fn is_member(_actor: Actor, action: Action(Operation)) -> Bool {
  action.organization == "lab"
}

fn access_tests() -> TestSuite {
  describe("Store query access", [
    it("limit the guide query to the authenticated owner", fn() {
      // Act
      let actual = scope()

      // Assert
      actual
      |> should
      |> be_equal(OwnAccess("studio", "kim"))
      |> or_fail_with(
        "Expected the operation to limit the guide query to the authenticated owner",
      )
    }),
    it("flag review before the guide query runs", fn() {
      // Act
      let actual = queryable()

      // Assert
      actual
      |> should
      |> be_equal(RequiresItem(
        "Use authorize_action for rules with conditions or review.",
      ))
      |> or_fail_with(
        "Expected the operation to flag review before the guide query runs",
      )
    }),
    it("deny rows when no permission matches", fn() {
      // Arrange
      let policy = rules()
      let person = Principal("lee", "lab", ["support", "editor"])
      let actor = Actor(ForPerson(person), [])

      // Act
      let actual = authorize_access(policy, actor, Read)

      // Assert
      actual
      |> should
      |> be_equal(NoAccess(
        "Add an allow rule for this authority and operation.",
      ))
      |> or_fail_with(
        "Expected the operation to deny rows when no permission matches",
      )
    }),
    it("retain all current membership roles on full access", fn() {
      // Arrange
      let policy = rules() |> allow(role("editor"), to: permission(Read))
      let person = Principal("lee", "lab", ["support", "editor"])
      let actor = Actor(ForPerson(person), [])

      // Act
      let actual = authorize_access(policy, actor, Read)

      // Assert
      actual
      |> should
      |> be_equal(FullAccess("lab", ["support", "editor"]))
      |> or_fail_with(
        "Expected the operation to retain all current membership roles on full access",
      )
    }),
    it("preserve owner scope alongside an unrelated grant", fn() {
      // Arrange
      let policy =
        rules()
        |> allow(owner(), to: permission(Read))
        |> allow(role("finance"), to: permission(Read))
      let person = Principal("lee", "lab", ["support", "editor"])
      let actor = Actor(ForPerson(person), [])

      // Act
      let actual = authorize_access(policy, actor, Read)

      // Assert
      actual
      |> should
      |> be_equal(OwnAccess("lab", "lee"))
      |> or_fail_with(
        "Expected the operation to preserve owner scope alongside an unrelated grant",
      )
    }),
    it("apply matching refusals before broad grants", fn() {
      // Arrange
      let policy =
        rules()
        |> deny(role("support"), to: permission(Read))
        |> allow(anyone(), to: permission(Read))
      let person = Principal("lee", "lab", ["support", "editor"])
      let actor = Actor(ForPerson(person), [])

      // Act
      let actual = authorize_access(policy, actor, Read)

      // Assert
      actual
      |> should
      |> be_equal(NoAccess("An explicit deny rule applies."))
      |> or_fail_with(
        "Expected the operation to apply matching refusals before broad grants",
      )
    }),
    it("avoid granting every row when owned rows are denied", fn() {
      // Arrange
      let policy =
        rules()
        |> allow(anyone(), to: permission(Read))
        |> deny(owner(), to: permission(Read))
      let person = Principal("lee", "lab", ["support", "editor"])
      let actor = Actor(ForPerson(person), [])

      // Act
      let actual = authorize_access(policy, actor, Read)

      // Assert
      actual
      |> should
      |> be_equal(NoAccess("An explicit deny rule applies."))
      |> or_fail_with(
        "Expected the operation to avoid granting every row when owned rows are denied",
      )
    }),
    it("reject even a conditional denial for a different role", fn() {
      // Arrange
      let policy =
        rules()
        |> allow(anyone(), to: permission(Read))
        |> deny(role("finance"), to: when(permission(Read), is_member))
      let person = Principal("lee", "lab", ["support", "editor"])
      let actor = Actor(ForPerson(person), [])

      // Act
      let actual = authorize_access(policy, actor, Read)

      // Assert
      actual
      |> should
      |> be_equal(NoAccess(
        "Use authorize_action for rules with conditions or review.",
      ))
      |> or_fail_with(
        "Expected the operation to reject even a conditional denial for a different role",
      )
    }),
    it("keep a conditional edit from preventing a read", fn() {
      // Arrange
      let policy =
        rules()
        |> allow(anyone(), to: permission(Read))
        |> allow(anyone(), to: when(permission(Edit), is_member))
      let person = Principal("lee", "lab", ["support", "editor"])
      let actor = Actor(ForPerson(person), [])

      // Act
      let actual = authorize_access(policy, actor, Read)

      // Assert
      actual
      |> should
      |> be_equal(FullAccess("lab", ["support", "editor"]))
      |> or_fail_with(
        "Expected the operation to keep a conditional edit from preventing a read",
      )
    }),
    it("reject an approval binding on the queried operation", fn() {
      // Arrange
      let policy =
        rules()
        |> allow(anyone(), to: permission(Read))
        |> allow(
          owner(),
          to: add_approval(permission(Read), ask(answered_by: role("editor"))),
        )
      let person = Principal("lee", "lab", ["support", "editor"])
      let actor = Actor(ForPerson(person), [])

      // Act
      let actual = authorize_access(policy, actor, Read)

      // Assert
      actual
      |> should
      |> be_equal(NoAccess(
        "Use authorize_action for rules with conditions or review.",
      ))
      |> or_fail_with(
        "Expected the operation to reject an approval binding on the queried operation",
      )
    }),
    it("require the named agent to have its own rule", fn() {
      // Arrange
      let policy = rules() |> allow(role("editor"), to: permission(Read))
      let person = Principal("lee", "lab", ["support", "editor"])
      let actor = Actor(ForPerson(person), [reader_ref()])

      // Act
      let actual = authorize_access(policy, actor, Read)

      // Assert
      actual
      |> should
      |> be_equal(NoAccess(
        "Add an allow rule with through for this agent and operation.",
      ))
      |> or_fail_with(
        "Expected the operation to require the named agent to have its own rule",
      )
    }),
    it("keep the principal owner condition through an explicit agent", fn() {
      // Arrange
      let policy =
        rules()
        |> allow(owner(), to: permission(Read))
        |> allow(through(anyone(), reader_ref()), to: permission(Read))
      let person = Principal("lee", "lab", ["support", "editor"])
      let actor = Actor(ForPerson(person), [reader_ref()])

      // Act
      let actual = authorize_access(policy, actor, Read)

      // Assert
      actual
      |> should
      |> be_equal(OwnAccess("lab", "lee"))
      |> or_fail_with(
        "Expected the operation to keep the principal owner condition through an explicit agent",
      )
    }),
    it("narrow broad personal access to the delegated owner rule", fn() {
      // Arrange
      let policy =
        rules()
        |> allow(role("editor"), to: permission(Read))
        |> allow(through(owner(), reader_ref()), to: permission(Read))
      let person = Principal("lee", "lab", ["support", "editor"])
      let actor = Actor(ForPerson(person), [reader_ref()])

      // Act
      let actual = authorize_access(policy, actor, Read)

      // Assert
      actual
      |> should
      |> be_equal(OwnAccess("lab", "lee"))
      |> or_fail_with(
        "Expected the operation to narrow broad personal access to the delegated owner rule",
      )
    }),
    it("refuse a missing intermediary in the delegation path", fn() {
      // Arrange
      let policy =
        rules()
        |> allow(role("editor"), to: permission(Read))
        |> allow(through(anyone(), helper_ref()), to: permission(Read))
      let person = Principal("lee", "lab", ["support", "editor"])
      let actor = Actor(ForPerson(person), [reader_ref(), helper_ref()])

      // Act
      let actual = authorize_access(policy, actor, Read)

      // Assert
      actual
      |> should
      |> be_equal(NoAccess(
        "Add an allow rule with through for this agent and operation.",
      ))
      |> or_fail_with(
        "Expected the operation to refuse a missing intermediary in the delegation path",
      )
    }),
    it("keep a stand-in within inherited personal scope", fn() {
      // Arrange
      let policy =
        rules()
        |> allow(owner(), to: permission(Read))
        |> set_agent_default(Inherits)
      let person = Principal("lee", "lab", ["support", "editor"])
      let actor = Actor(StandingInFor(person, GrantId("grant")), [reader_ref()])

      // Act
      let actual = authorize_access(policy, actor, Read)

      // Assert
      actual
      |> should
      |> be_equal(OwnAccess("lab", "lee"))
      |> or_fail_with(
        "Expected the operation to keep a stand-in within inherited personal scope",
      )
    }),
    it("reject a stand-in without an agent", fn() {
      // Arrange
      let policy = rules() |> allow(anyone(), to: permission(Read))
      let person = Principal("lee", "lab", ["support", "editor"])
      let actor = Actor(StandingInFor(person, GrantId("grant")), [])

      // Act
      let actual = authorize_access(policy, actor, Read)

      // Assert
      actual
      |> should
      |> be_equal(NoAccess("Supply current authority for this organization."))
      |> or_fail_with(
        "Expected the operation to reject a stand-in without an agent",
      )
    }),
    it("avoid authorizing a delegated query that needs review", fn() {
      // Arrange
      let policy =
        rules()
        |> allow(anyone(), to: permission(Read))
        |> set_agent_default(AsksFirst(role("reviewer")))
      let person = Principal("lee", "lab", ["support", "editor"])
      let actor = Actor(ForPerson(person), [reader_ref()])

      // Act
      let actual = authorize_access(policy, actor, Read)

      // Assert
      actual
      |> should
      |> be_equal(NoAccess(
        "Resolve review for this actor with authorize_action.",
      ))
      |> or_fail_with(
        "Expected the operation to avoid authorizing a delegated query that needs review",
      )
    }),
    it("exclude sponsor roles from agent row selection", fn() {
      // Arrange
      let policy = rules() |> allow(itself(bot_ref()), to: permission(Read))
      let person = Principal("lee", "lab", ["support", "editor"])
      let actor = Actor(AsItself(bot_ref(), "lab", [person]), [])

      // Act
      let actual = authorize_access(policy, actor, Read)

      // Assert
      actual
      |> should
      |> be_equal(FullAccess("lab", []))
      |> or_fail_with(
        "Expected the operation to exclude sponsor roles from agent row selection",
      )
    }),
    it("refuse sponsor authority on an agent query", fn() {
      // Arrange
      let policy = rules() |> allow(role("editor"), to: permission(Read))
      let person = Principal("lee", "lab", ["support", "editor"])
      let actor = Actor(AsItself(bot_ref(), "lab", [person]), [])

      // Act
      let actual = authorize_access(policy, actor, Read)

      // Assert
      actual
      |> should
      |> be_equal(NoAccess(
        "Supply a current, explicitly permitted agent identity.",
      ))
      |> or_fail_with(
        "Expected the operation to refuse sponsor authority on an agent query",
      )
    }),
    it("accept a query with no item predicates", fn() {
      // Arrange
      let policy = rules() |> allow(anyone(), to: permission(Read))

      // Act
      let actual = validate_access(policy, Read)

      // Assert
      actual
      |> should
      |> be_equal(Queryable)
      |> or_fail_with(
        "Expected the operation to accept a query with no item predicates",
      )
    }),
  ])
}

fn saved_tests() -> TestSuite {
  describe("Stored authorization rules", [
    it("preserve an explicit base denial against a saved grant", fn() {
      // Arrange
      let base = rules() |> deny(anyone(), to: permission(Read))
      let local = rules() |> allow(role("editor"), to: permission(Read))
      let assert Ok(names) = registry()
      let assert Ok(stored) = save(local)
      let assert Ok(combined) = apply_saved_entries(base, stored, names)
      let actor = Actor(ForPerson(Principal("lee", "lab", ["editor"])), [])
      let action = Action(Read, "lab", None)

      // Act
      let actual = authorize_with_audit(combined, actor, action)

      // Assert
      actual
      |> should
      |> be_equal(AuditRecord(
        actor,
        action,
        Deny("An explicit deny rule applies."),
        MatchedRule(1, anyone(), []),
      ))
      |> or_fail_with("Keep the decisive denial in the combined snapshot")
    }),
    it("apply a saved denial over an existing grant", fn() {
      // Arrange
      let base = rules() |> allow(anyone(), to: permission(Read))
      let assert Ok(local) =
        restore(rules() |> deny(role("editor"), to: permission(Read)))
      let combined = add_rule_entries(base, from: local)
      let actor = Actor(ForPerson(Principal("lee", "lab", ["editor"])), [])
      let action = Action(Read, "lab", None)

      // Act
      let actual = authorize_with_audit(combined, actor, action)

      // Assert
      actual
      |> should
      |> be_equal(AuditRecord(
        actor,
        action,
        Deny("An explicit deny rule applies."),
        MatchedRule(0, role("editor"), []),
      ))
      |> or_fail_with("Organization denials must remain effective")
    }),
    it(
      "retain a base approval requirement when a saved entry grants access",
      fn() {
        // Arrange
        let review = ask(answered_by: role("reviewer"))
        let base =
          rules()
          |> allow(anyone(), to: permission(Read) |> add_approval(review))
        let assert Ok(local) =
          restore(rules() |> allow(role("editor"), to: permission(Read)))
        let combined = add_rule_entries(base, from: local)
        let actor = Actor(ForPerson(Principal("lee", "lab", ["editor"])), [])

        // Act
        let actual =
          authorize_action(combined, actor, Action(Read, "lab", None))

        // Assert
        actual
        |> should
        |> be_equal(Ask(review))
        |> or_fail_with(
          "A later permission cannot discharge an outstanding review",
        )
      },
    ),
    it("preserve the selected base delegation mode with an empty source", fn() {
      // Arrange
      let mode = AsksFirst(role("reviewer"))
      let base =
        rules()
        |> set_agent_default(mode)
        |> allow(anyone(), to: permission(Read))
      let source = rules() |> set_agent_default(Inherits)
      let actor = Actor(ForPerson(Principal("lee", "lab", [])), [reader_ref()])
      let combined = add_rule_entries(base, from: source)

      // Act
      let actual = #(
        get_agent_default(combined),
        authorize_action(combined, actor, Action(Read, "lab", None)),
      )

      // Assert
      actual
      |> should
      |> be_equal(#(mode, Ask(ask(answered_by: role("reviewer")))))
      |> or_fail_with(
        "Copying entries cannot import a different delegation mode",
      )
    }),
    it("preserve the exact declaration order of each set of entries", fn() {
      // Arrange
      let base = rules() |> allow(role("editor"), to: permission(Read))
      let source =
        rules()
        |> deny(role("reviewer"), to: permission(Read))
        |> allow(role("editor"), to: permission(Edit))
      let expected =
        base
        |> deny(role("reviewer"), to: permission(Read))
        |> allow(role("editor"), to: permission(Edit))

      // Act
      let actual = add_rule_entries(base, from: source)

      // Assert
      actual
      |> should
      |> be_equal(expected)
      |> or_fail_with(
        "Stored and declared entries need the same order and evidence positions",
      )
    }),
    it("reject an unknown saved matcher before adding any entries", fn() {
      // Arrange
      let base = rules() |> allow(anyone(), to: permission(Read))
      let assert Ok(stored) =
        save(rules() |> deny(role("editor"), to: permission(Read)))
      let assert Ok(names) =
        create_rule_names(operations: [#("read", Read)], matchers: [])

      // Act
      let actual = apply_saved_entries(base, stored, names)

      // Assert
      actual
      |> should
      |> be_equal(
        Error(Invalid(
          "Invalid saved authorization rules",
          UnknownReference(MatcherName, "editor"),
        )),
      )
      |> or_fail_with("A missing denial registration must fail the entire load")
    }),
    it("use the registered matcher from the guide", fn() {
      // Act
      let actual = saved()

      // Assert
      actual
      |> should
      |> be_equal(Ok(Allow))
      |> or_fail_with(
        "Expected the operation to use the registered matcher from the guide",
      )
    }),
    it("preserve a denial alongside an editor grant", fn() {
      // Arrange
      let policy =
        rules()
        |> allow(role("editor"), to: permission(Read))
        |> deny(anyone(), to: permission(Read))
      let actor = Actor(ForPerson(Principal("lee", "lab", ["editor"])), [])
      let action = Action(Read, "lab", None)

      // Act
      let actual = restore(policy) |> map(authorize_action(_, actor, action))

      // Assert
      actual
      |> should
      |> be_equal(Ok(Deny("An explicit deny rule applies.")))
      |> or_fail_with(
        "Expected the operation to preserve a denial alongside an editor grant",
      )
    }),
    it("preserve the delegated reader path", fn() {
      // Arrange
      let policy =
        rules()
        |> allow(role("editor"), to: permission(Read))
        |> allow(through(role("editor"), reader_ref()), to: permission(Read))
      let actor =
        Actor(ForPerson(Principal("lee", "lab", ["editor"])), [reader_ref()])
      let action = Action(Read, "lab", None)

      // Act
      let actual = restore(policy) |> map(authorize_action(_, actor, action))

      // Assert
      actual
      |> should
      |> be_equal(Ok(Allow))
      |> or_fail_with(
        "Expected the operation to preserve the delegated reader path",
      )
    }),
    it("preserve unmatched delegation under explicit rules", fn() {
      // Arrange
      let policy = rules() |> allow(role("editor"), to: permission(Read))
      let actor =
        Actor(ForPerson(Principal("lee", "lab", ["editor"])), [reader_ref()])
      let action = Action(Read, "lab", None)

      // Act
      let actual = restore(policy) |> map(authorize_action(_, actor, action))

      // Assert
      actual
      |> should
      |> be_equal(
        Ok(Deny("Add an allow rule with through for this agent and operation.")),
      )
      |> or_fail_with(
        "Expected the operation to preserve unmatched delegation under explicit rules",
      )
    }),
    it("preserve inherited access on reload", fn() {
      // Arrange
      let policy =
        rules()
        |> allow(role("editor"), to: permission(Read))
        |> set_agent_default(Inherits)
      let actor =
        Actor(ForPerson(Principal("lee", "lab", ["editor"])), [reader_ref()])
      let action = Action(Read, "lab", None)

      // Act
      let actual = restore(policy) |> map(authorize_action(_, actor, action))

      // Assert
      actual
      |> should
      |> be_equal(Ok(Allow))
      |> or_fail_with(
        "Expected the operation to preserve inherited access on reload",
      )
    }),
    it("preserve review before delegated access", fn() {
      // Arrange
      let policy =
        rules()
        |> allow(role("editor"), to: permission(Read))
        |> set_agent_default(AsksFirst(role("reviewer")))
      let actor =
        Actor(ForPerson(Principal("lee", "lab", ["editor"])), [reader_ref()])
      let action = Action(Read, "lab", None)

      // Act
      let actual = restore(policy) |> map(authorize_action(_, actor, action))

      // Assert
      actual
      |> should
      |> be_equal(Ok(Ask(AnsweredBy(role("reviewer")))))
      |> or_fail_with(
        "Expected the operation to preserve review before delegated access",
      )
    }),
    it("preserve the operation identity", fn() {
      // Arrange
      let policy = rules() |> allow(role("editor"), to: permission(Read))
      let actor = Actor(ForPerson(Principal("lee", "lab", ["editor"])), [])
      let action = Action(Edit, "lab", None)

      // Act
      let actual = restore(policy) |> map(authorize_action(_, actor, action))

      // Assert
      actual
      |> should
      |> be_equal(
        Ok(Deny("Add an allow rule for this authority and operation.")),
      )
      |> or_fail_with(
        "Expected the operation to preserve the operation identity",
      )
    }),
    it("keep named owner access", fn() {
      // Arrange
      let policy = rules() |> allow(owner(), to: permission(Read))
      let actor = Actor(ForPerson(Principal("lee", "lab", ["editor"])), [])
      let action = Action(Read, "lab", Some("lee"))

      // Act
      let actual = restore(policy) |> map(authorize_action(_, actor, action))

      // Assert
      actual
      |> should
      |> be_equal(Ok(Allow))
      |> or_fail_with("Expected the operation to keep named owner access")
    }),
    it("require a stored reviewer", fn() {
      // Arrange
      let policy =
        rules()
        |> allow(
          anyone(),
          to: add_approval(permission(Read), ask(answered_by: role("reviewer"))),
        )
      let actor = Actor(ForPerson(Principal("lee", "lab", ["editor"])), [])
      let action = Action(Read, "lab", None)

      // Act
      let actual = restore(policy) |> map(authorize_action(_, actor, action))

      // Assert
      actual
      |> should
      |> be_equal(Ok(Ask(AnsweredBy(role("reviewer")))))
      |> or_fail_with("Expected the operation to require a stored reviewer")
    }),
    it("carry both outstanding reviewer bindings in order", fn() {
      // Arrange
      let policy =
        rules()
        |> allow(
          anyone(),
          to: permission(Read)
            |> add_approval(ask(answered_by: role("reviewer")))
            |> add_approval(ask(answered_by: role("editor"))),
        )
      let actor = Actor(ForPerson(Principal("lee", "lab", ["editor"])), [])
      let action = Action(Read, "lab", None)

      // Act
      let actual = restore(policy) |> map(authorize_action(_, actor, action))

      // Assert
      actual
      |> should
      |> be_equal(
        Ok(
          Ask(Outstanding(
            AnsweredBy(role("reviewer")),
            AnsweredBy(role("editor")),
          )),
        ),
      )
      |> or_fail_with(
        "Expected the operation to carry both outstanding reviewer bindings in order",
      )
    }),
    it("preserve the order across separate review entries", fn() {
      // Arrange
      let policy =
        rules()
        |> allow(
          anyone(),
          to: add_approval(permission(Read), ask(answered_by: role("reviewer"))),
        )
        |> allow(
          anyone(),
          to: add_approval(permission(Read), ask(answered_by: role("editor"))),
        )
      let actor = Actor(ForPerson(Principal("lee", "lab", ["editor"])), [])
      let action = Action(Read, "lab", None)

      // Act
      let actual = restore(policy) |> map(authorize_action(_, actor, action))

      // Assert
      actual
      |> should
      |> be_equal(
        Ok(
          Ask(Outstanding(
            AnsweredBy(role("reviewer")),
            AnsweredBy(role("editor")),
          )),
        ),
      )
      |> or_fail_with(
        "Expected the operation to preserve the order across separate review entries",
      )
    }),
    it("preserve owner scope after loading a query rule", fn() {
      // Arrange
      let policy = rules() |> allow(owner(), to: permission(Read))
      let actor = Actor(ForPerson(Principal("lee", "lab", [])), [])

      // Act
      let actual = restore(policy) |> map(authorize_access(_, actor, Read))

      // Assert
      actual
      |> should
      |> be_equal(Ok(OwnAccess("lab", "lee")))
      |> or_fail_with(
        "Expected the operation to preserve owner scope after loading a query rule",
      )
    }),
    it("reject duplicate operation names", fn() {
      // Arrange
      let bindings = [#("access", Read), #("access", Edit)]

      // Act
      let actual = create_rule_names(operations: bindings, matchers: [])

      // Assert
      actual
      |> should
      |> be_equal(
        Error(Invalid(
          "Invalid saved authorization rules",
          AmbiguousReference(OperationName),
        )),
      )
      |> or_fail_with(
        "Expected the operation to reject duplicate operation names",
      )
    }),
    it("reject ambiguous names for the same matcher", fn() {
      // Arrange
      let bindings = [#("x", anyone()), #("y", anyone())]

      // Act
      let actual =
        create_rule_names(operations: [#("read", Read)], matchers: bindings)

      // Assert
      actual
      |> should
      |> be_equal(
        Error(Invalid(
          "Invalid saved authorization rules",
          AmbiguousReference(MatcherName),
        )),
      )
      |> or_fail_with(
        "Expected the operation to reject ambiguous names for the same matcher",
      )
    }),
    it("refuse to save a code-only condition", fn() {
      // Arrange
      let policy =
        rules() |> deny(anyone(), to: when(permission(Read), is_guest))

      // Act
      let actual = save(policy)

      // Assert
      actual
      |> should
      |> be_equal(
        Error(Invalid("Invalid saved authorization rules", CodeOnlyCondition)),
      )
      |> or_fail_with(
        "Expected the operation to refuse to save a code-only condition",
      )
    }),
    it("refuse to save a missing operation", fn() {
      // Arrange
      let policy = rules() |> allow(anyone(), to: permission(Remove))

      // Act
      let actual = save(policy)

      // Assert
      actual
      |> should
      |> be_equal(
        Error(Invalid(
          "Invalid saved authorization rules",
          UnregisteredValue(OperationName),
        )),
      )
      |> or_fail_with(
        "Expected the operation to refuse to save a missing operation",
      )
    }),
    it("refuse to save an unregistered subject", fn() {
      // Arrange
      let policy = rules() |> allow(role("removed"), to: permission(Read))

      // Act
      let actual = save(policy)

      // Assert
      actual
      |> should
      |> be_equal(
        Error(Invalid(
          "Invalid saved authorization rules",
          UnregisteredValue(MatcherName),
        )),
      )
      |> or_fail_with(
        "Expected the operation to refuse to save an unregistered subject",
      )
    }),
    it("refuse to save a missing reviewer", fn() {
      // Arrange
      let policy =
        rules()
        |> allow(
          anyone(),
          to: add_approval(permission(Read), ask(answered_by: role("removed"))),
        )

      // Act
      let actual = save(policy)

      // Assert
      actual
      |> should
      |> be_equal(
        Error(Invalid(
          "Invalid saved authorization rules",
          UnregisteredValue(MatcherName),
        )),
      )
      |> or_fail_with(
        "Expected the operation to refuse to save a missing reviewer",
      )
    }),
    it("refuse to save an unregistered review policy", fn() {
      // Arrange
      let policy =
        rules()
        |> allow(
          anyone(),
          to: add_approval(
            permission(Read),
            create_review_requirement(policy: ReviewPolicyRef("p", "v")),
          ),
        )

      // Act
      let actual = save(policy)

      // Assert
      actual
      |> should
      |> be_equal(
        Error(Invalid(
          "Invalid saved authorization rules",
          UnregisteredPolicy(ReviewPolicyRef("p", "v")),
        )),
      )
      |> or_fail_with(
        "Expected the operation to refuse to save an unregistered review policy",
      )
    }),
    it("reject an unknown operation", fn() {
      // Arrange
      let input =
        "{\"mode\":{\"type\":\"needs_rule\"},\"entries\":[{\"operation\":\"read\",\"matcher\":\"any\",\"effect\":\"allow\",\"conditions\":[],\"approval\":null},{\"operation\":\"missing\",\"matcher\":\"any\",\"effect\":\"allow\",\"conditions\":[],\"approval\":null}]}"

      // Act
      let actual = load(input)

      // Assert
      actual
      |> should
      |> be_equal(
        Error(Invalid(
          "Invalid saved authorization rules",
          UnknownReference(OperationName, "missing"),
        )),
      )
      |> or_fail_with("Expected the operation to reject an unknown operation")
    }),
    it("reject a missing denial subject without keeping the grant", fn() {
      // Arrange
      let input =
        "{\"mode\":{\"type\":\"needs_rule\"},\"entries\":[{\"operation\":\"read\",\"matcher\":\"any\",\"effect\":\"allow\",\"conditions\":[],\"approval\":null},{\"operation\":\"read\",\"matcher\":\"gone\",\"effect\":\"deny\",\"conditions\":[],\"approval\":null}]}"

      // Act
      let actual = load(input)

      // Assert
      actual
      |> should
      |> be_equal(
        Error(Invalid(
          "Invalid saved authorization rules",
          UnknownReference(MatcherName, "gone"),
        )),
      )
      |> or_fail_with(
        "Expected the operation to reject a missing denial subject without keeping the grant",
      )
    }),
    it("reject an unknown effect", fn() {
      // Arrange
      let input =
        "{\"mode\":{\"type\":\"needs_rule\"},\"entries\":[{\"operation\":\"read\",\"matcher\":\"any\",\"effect\":\"allow\",\"conditions\":[],\"approval\":null},{\"operation\":\"read\",\"matcher\":\"any\",\"effect\":\"permit_later\",\"conditions\":[],\"approval\":null}]}"

      // Act
      let actual = load(input)

      // Assert
      actual
      |> should
      |> be_equal(
        Error(Invalid("Invalid saved authorization rules", UnknownEffect)),
      )
      |> or_fail_with("Expected the operation to reject an unknown effect")
    }),
    it("reject an unknown reviewer", fn() {
      // Arrange
      let input =
        "{\"mode\":{\"type\":\"needs_rule\"},\"entries\":[{\"operation\":\"read\",\"matcher\":\"any\",\"effect\":\"allow\",\"conditions\":[],\"approval\":null},{\"operation\":\"read\",\"matcher\":\"any\",\"effect\":\"allow\",\"conditions\":[],\"approval\":{\"reviewer\":\"lost\"}}]}"

      // Act
      let actual = load(input)

      // Assert
      actual
      |> should
      |> be_equal(
        Error(Invalid(
          "Invalid saved authorization rules",
          UnknownReference(MatcherName, "lost"),
        )),
      )
      |> or_fail_with("Expected the operation to reject an unknown reviewer")
    }),
    it("reject an unknown nested reviewer", fn() {
      // Arrange
      let input =
        "{\"mode\":{\"type\":\"needs_rule\"},\"entries\":[{\"operation\":\"read\",\"matcher\":\"any\",\"effect\":\"allow\",\"conditions\":[],\"approval\":null},{\"operation\":\"read\",\"matcher\":\"any\",\"effect\":\"allow\",\"conditions\":[],\"approval\":{\"first\":{\"reviewer\":\"reviewer\"},\"second\":{\"reviewer\":\"lost\"}}}]}"

      // Act
      let actual = load(input)

      // Assert
      actual
      |> should
      |> be_equal(
        Error(Invalid(
          "Invalid saved authorization rules",
          UnknownReference(MatcherName, "lost"),
        )),
      )
      |> or_fail_with(
        "Expected the operation to reject an unknown nested reviewer",
      )
    }),
    it("reject an unsupported approval variant", fn() {
      // Arrange
      let input =
        "{\"mode\":{\"type\":\"needs_rule\"},\"entries\":[{\"operation\":\"read\",\"matcher\":\"any\",\"effect\":\"allow\",\"conditions\":[],\"approval\":null},{\"operation\":\"read\",\"matcher\":\"any\",\"effect\":\"allow\",\"conditions\":[],\"approval\":{\"operator\":true}}]}"

      // Act
      let actual = load(input)

      // Assert
      actual
      |> should
      |> be_equal(
        Error(Invalid("Invalid saved authorization rules", UnknownApproval)),
      )
      |> or_fail_with(
        "Expected the operation to reject an unsupported approval variant",
      )
    }),
    it("reject a named condition with no code binding", fn() {
      // Arrange
      let input =
        "{\"mode\":{\"type\":\"needs_rule\"},\"entries\":[{\"operation\":\"read\",\"matcher\":\"any\",\"effect\":\"allow\",\"conditions\":[],\"approval\":null},{\"operation\":\"read\",\"matcher\":\"any\",\"effect\":\"allow\",\"conditions\":[\"is_current\"],\"approval\":null}]}"

      // Act
      let actual = load(input)

      // Assert
      actual
      |> should
      |> be_equal(
        Error(Invalid("Invalid saved authorization rules", CodeOnlyCondition)),
      )
      |> or_fail_with(
        "Expected the operation to reject a named condition with no code binding",
      )
    }),
    it("reject an unrecognized restriction", fn() {
      // Arrange
      let input =
        "{\"mode\":{\"type\":\"needs_rule\"},\"entries\":[{\"operation\":\"read\",\"matcher\":\"any\",\"effect\":\"allow\",\"conditions\":[],\"approval\":null},{\"operation\":\"read\",\"matcher\":\"any\",\"effect\":\"allow\",\"conditions\":[],\"approval\":null,\"unless\":\"excluded\"}]}"

      // Act
      let actual = load(input)

      // Assert
      actual
      |> should
      |> be_equal(
        Error(Invalid("Invalid saved authorization rules", InvalidRuleShape)),
      )
      |> or_fail_with(
        "Expected the operation to reject an unrecognized restriction",
      )
    }),
    it("reject a missing approval field", fn() {
      // Arrange
      let input =
        "{\"mode\":{\"type\":\"needs_rule\"},\"entries\":[{\"operation\":\"read\",\"matcher\":\"any\",\"effect\":\"allow\",\"conditions\":[],\"approval\":null},{\"operation\":\"read\",\"matcher\":\"any\",\"effect\":\"allow\",\"conditions\":[]}]}"

      // Act
      let actual = load(input)

      // Assert
      actual
      |> should
      |> be_equal(
        Error(Invalid("Invalid saved authorization rules", InvalidRuleShape)),
      )
      |> or_fail_with(
        "Expected the operation to reject a missing approval field",
      )
    }),
    it("reject an unknown delegation mode", fn() {
      // Arrange
      let input =
        "{\"mode\":{\"type\":\"automatic\"},\"entries\":[{\"operation\":\"read\",\"matcher\":\"any\",\"effect\":\"allow\",\"conditions\":[],\"approval\":null}]}"

      // Act
      let actual = load(input)

      // Assert
      actual
      |> should
      |> be_equal(
        Error(Invalid("Invalid saved authorization rules", UnknownMode)),
      )
      |> or_fail_with(
        "Expected the operation to reject an unknown delegation mode",
      )
    }),
    it("reject a missing mode reviewer", fn() {
      // Arrange
      let input =
        "{\"mode\":{\"type\":\"asks_first\",\"reviewer\":\"gone\"},\"entries\":[{\"operation\":\"read\",\"matcher\":\"any\",\"effect\":\"allow\",\"conditions\":[],\"approval\":null}]}"

      // Act
      let actual = load(input)

      // Assert
      actual
      |> should
      |> be_equal(
        Error(Invalid(
          "Invalid saved authorization rules",
          UnknownReference(MatcherName, "gone"),
        )),
      )
      |> or_fail_with(
        "Expected the operation to reject a missing mode reviewer",
      )
    }),
    it("reject extra delegation parameters", fn() {
      // Arrange
      let input =
        "{\"mode\":{\"type\":\"inherits\",\"extra\":true},\"entries\":[{\"operation\":\"read\",\"matcher\":\"any\",\"effect\":\"allow\",\"conditions\":[],\"approval\":null}]}"

      // Act
      let actual = load(input)

      // Assert
      actual
      |> should
      |> be_equal(
        Error(Invalid("Invalid saved authorization rules", InvalidRuleShape)),
      )
      |> or_fail_with(
        "Expected the operation to reject extra delegation parameters",
      )
    }),
    it("reject truncated rule JSON", fn() {
      // Arrange
      let input = "{"

      // Act
      let actual = load(input)

      // Assert
      actual
      |> should
      |> be_equal(
        Error(Invalid(
          "Invalid saved authorization rules",
          InvalidRuleJson(UnexpectedEndOfInput),
        )),
      )
      |> or_fail_with("Expected the operation to reject truncated rule JSON")
    }),
    it("reject a non-text rule effect", fn() {
      // Arrange
      let input =
        "{\"mode\":{\"type\":\"needs_rule\"},\"entries\":[{\"operation\":\"read\",\"matcher\":\"any\",\"effect\":\"allow\",\"conditions\":[],\"approval\":null},{\"operation\":\"read\",\"matcher\":\"any\",\"effect\":1,\"conditions\":[],\"approval\":null}]}"

      // Act
      let actual = load(input)

      // Assert
      actual
      |> should
      |> be_equal(
        Error(Invalid(
          "Invalid saved authorization rules",
          InvalidRuleJson(
            UnableToDecode([DecodeError("String", "Int", ["effect"])]),
          ),
        )),
      )
      |> or_fail_with("Expected the operation to reject a non-text rule effect")
    }),
  ])
}

fn registry() -> Result(RuleNames(Operation), Error(RuleFault)) {
  create_rule_names(operations: [#("read", Read), #("edit", Edit)], matchers: [
    #("any", anyone()),
    #("editor", role("editor")),
    #("reviewer", role("reviewer")),
    #("reader", through(role("editor"), reader_ref())),
    #("owner", owner()),
  ])
}

fn save(policy: Rules(Operation)) -> Result(String, Error(RuleFault)) {
  use names <- try(registry())
  serialize_rules(policy, using: names)
}

fn load(input: String) -> Result(Rules(Operation), Error(RuleFault)) {
  use names <- try(registry())
  deserialize_rules(input, using: names)
}

fn restore(
  policy: Rules(Operation),
) -> Result(Rules(Operation), Error(RuleFault)) {
  use stored <- try(save(policy))
  load(stored)
}

fn audience_tests() -> TestSuite {
  describe("Shared store predicates", [
    it("preserve distinct reader roles in the guide", fn() {
      // Arrange
      let lee = Actor(ForPerson(Principal("lee", "lab", ["support"])), [])
      let kim = Actor(ForPerson(Principal("kim", "lab", ["finance"])), [])

      // Act
      let actual = audience()

      // Assert
      actual
      |> should
      |> be_equal(SharedAccess(AllRows(lee), [AllRows(kim)]))
      |> or_fail_with(
        "Expected the operation to preserve distinct reader roles in the guide",
      )
    }),
    it("always include the accountable actor", fn() {
      // Arrange
      let policy = rules() |> allow(anyone(), to: permission(Read))
      let accountable =
        Actor(ForPerson(Principal("lee", "lab", ["support"])), [])

      // Act
      let actual =
        authorize_audience(policy, Read, by: accountable, readers: [])

      // Assert
      actual
      |> should
      |> be_equal(SharedAccess(AllRows(accountable), []))
      |> or_fail_with(
        "Expected the operation to always include the accountable actor",
      )
    }),
    it("keep owner restrictions alongside other full readers", fn() {
      // Arrange
      let policy =
        rules()
        |> allow(owner(), to: permission(Read))
        |> allow(role("finance"), to: permission(Read))
      let accountable =
        Actor(ForPerson(Principal("lee", "lab", ["support"])), [])
      let kim = Actor(ForPerson(Principal("kim", "lab", ["finance"])), [])

      // Act
      let actual =
        authorize_audience(policy, Read, by: accountable, readers: [Some(kim)])

      // Assert
      actual
      |> should
      |> be_equal(SharedAccess(OwnedRows(accountable), [AllRows(kim)]))
      |> or_fail_with(
        "Expected the operation to keep owner restrictions alongside other full readers",
      )
    }),
    it("keep owner restrictions for separate people", fn() {
      // Arrange
      let policy = rules() |> allow(owner(), to: permission(Read))
      let accountable =
        Actor(ForPerson(Principal("lee", "lab", ["support"])), [])
      let kim = Actor(ForPerson(Principal("kim", "lab", ["finance"])), [])

      // Act
      let actual =
        authorize_audience(policy, Read, by: accountable, readers: [Some(kim)])

      // Assert
      actual
      |> should
      |> be_equal(SharedAccess(OwnedRows(accountable), [OwnedRows(kim)]))
      |> or_fail_with(
        "Expected the operation to keep owner restrictions for separate people",
      )
    }),
    it(
      "fail the whole audience when the accountable actor lacks permission",
      fn() {
        // Arrange
        let policy = rules() |> allow(role("finance"), to: permission(Read))
        let accountable =
          Actor(ForPerson(Principal("lee", "lab", ["support"])), [])
        let kim = Actor(ForPerson(Principal("kim", "lab", ["finance"])), [])

        // Act
        let actual =
          authorize_audience(policy, Read, by: accountable, readers: [Some(kim)])

        // Assert
        actual
        |> should
        |> be_equal(NoAudience(
          "Add an allow rule for this authority and operation.",
        ))
        |> or_fail_with(
          "Expected the operation to fail the whole audience when the accountable actor lacks permission",
        )
      },
    ),
    it("fail the whole audience when a reader lacks permission", fn() {
      // Arrange
      let policy = rules() |> allow(role("support"), to: permission(Read))
      let accountable =
        Actor(ForPerson(Principal("lee", "lab", ["support"])), [])
      let kim = Actor(ForPerson(Principal("kim", "lab", ["finance"])), [])

      // Act
      let actual =
        authorize_audience(policy, Read, by: accountable, readers: [Some(kim)])

      // Assert
      actual
      |> should
      |> be_equal(NoAudience(
        "Add an allow rule for this authority and operation.",
      ))
      |> or_fail_with(
        "Expected the operation to fail the whole audience when a reader lacks permission",
      )
    }),
    it("reject a missing reader in the middle of a resolved audience", fn() {
      // Arrange
      let policy = rules() |> allow(anyone(), to: permission(Read))
      let accountable =
        Actor(ForPerson(Principal("lee", "lab", ["support"])), [])
      let kim = Actor(ForPerson(Principal("kim", "lab", ["finance"])), [])

      // Act
      let actual =
        authorize_audience(policy, Read, by: accountable, readers: [
          Some(kim),
          None,
          Some(accountable),
        ])

      // Assert
      actual
      |> should
      |> be_equal(NoAudience("Supply a current identity for every reader."))
      |> or_fail_with(
        "Expected the operation to reject a missing reader in the middle of a resolved audience",
      )
    }),
    it("refuse the same person in a different organization", fn() {
      // Arrange
      let policy = rules() |> allow(anyone(), to: permission(Read))
      let accountable =
        Actor(ForPerson(Principal("lee", "lab", ["support"])), [])
      let other = Actor(ForPerson(Principal("lee", "other", ["support"])), [])

      // Act
      let actual =
        authorize_audience(policy, Read, by: accountable, readers: [Some(other)])

      // Assert
      actual
      |> should
      |> be_equal(NoAudience(
        "Every reader must belong to the same organization.",
      ))
      |> or_fail_with(
        "Expected the operation to refuse the same person in a different organization",
      )
    }),
    it("keep the validated grant and full path on a delegated reader", fn() {
      // Arrange
      let policy =
        rules()
        |> allow(anyone(), to: permission(Read))
        |> set_agent_default(Inherits)
      let accountable =
        Actor(ForPerson(Principal("lee", "lab", ["support"])), [])
      let reader =
        Actor(
          StandingInFor(Principal("lee", "lab", ["support"]), GrantId("g")),
          [worker_ref(), helper_ref()],
        )

      // Act
      let actual =
        authorize_audience(policy, Read, by: accountable, readers: [
          Some(reader),
        ])

      // Assert
      actual
      |> should
      |> be_equal(SharedAccess(AllRows(accountable), [AllRows(reader)]))
      |> or_fail_with(
        "Expected the operation to keep the validated grant and full path on a delegated reader",
      )
    }),
    it("refuse inherited access when an intermediary is denied", fn() {
      // Arrange
      let policy =
        rules()
        |> allow(anyone(), to: permission(Read))
        |> set_agent_default(Inherits)
        |> deny(through(anyone(), worker_ref()), to: permission(Read))
      let accountable =
        Actor(ForPerson(Principal("lee", "lab", ["support"])), [])
      let reader =
        Actor(
          StandingInFor(Principal("lee", "lab", ["support"]), GrantId("g")),
          [worker_ref(), helper_ref()],
        )

      // Act
      let actual =
        authorize_audience(policy, Read, by: accountable, readers: [
          Some(reader),
        ])

      // Assert
      actual
      |> should
      |> be_equal(NoAudience("An explicit deny rule applies."))
      |> or_fail_with(
        "Expected the operation to refuse inherited access when an intermediary is denied",
      )
    }),
    it("reject item conditions even when a broad grant matches", fn() {
      // Arrange
      let policy =
        rules()
        |> allow(anyone(), to: permission(Read))
        |> deny(role("finance"), to: when(permission(Read), is_guest))
      let accountable =
        Actor(ForPerson(Principal("lee", "lab", ["support"])), [])

      // Act
      let actual =
        authorize_audience(policy, Read, by: accountable, readers: [])

      // Assert
      actual
      |> should
      |> be_equal(NoAudience(
        "Use authorize_action for rules with conditions or review.",
      ))
      |> or_fail_with(
        "Expected the operation to reject item conditions even when a broad grant matches",
      )
    }),
    it("reject review requirements on a shared operation", fn() {
      // Arrange
      let policy =
        rules()
        |> allow(
          owner(),
          to: add_approval(permission(Read), ask(answered_by: role("reviewer"))),
        )
      let accountable =
        Actor(ForPerson(Principal("lee", "lab", ["support"])), [])

      // Act
      let actual =
        authorize_audience(policy, Read, by: accountable, readers: [])

      // Assert
      actual
      |> should
      |> be_equal(NoAudience(
        "Use authorize_action for rules with conditions or review.",
      ))
      |> or_fail_with(
        "Expected the operation to reject review requirements on a shared operation",
      )
    }),
    it("keep self authority separate from sponsor membership", fn() {
      // Arrange
      let policy =
        rules()
        |> allow(role("support"), to: permission(Read))
        |> allow(itself(worker_ref()), to: permission(Read))
      let accountable =
        Actor(ForPerson(Principal("lee", "lab", ["support"])), [])
      let bot =
        Actor(
          AsItself(worker_ref(), "lab", [Principal("lee", "lab", ["support"])]),
          [],
        )

      // Act
      let actual =
        authorize_audience(policy, Read, by: accountable, readers: [Some(bot)])

      // Assert
      actual
      |> should
      |> be_equal(SharedAccess(AllRows(accountable), [AllRows(bot)]))
      |> or_fail_with(
        "Expected the operation to keep self authority separate from sponsor membership",
      )
    }),
    it(
      "preserve reader order and distinct authorities of the same person",
      fn() {
        // Arrange
        let policy = rules() |> allow(anyone(), to: permission(Read))
        let accountable =
          Actor(ForPerson(Principal("lee", "lab", ["support"])), [])
        let kim = Actor(ForPerson(Principal("kim", "lab", ["finance"])), [])

        // Act
        let actual =
          authorize_audience(policy, Read, by: accountable, readers: [
            Some(kim),
            Some(accountable),
            Some(kim),
          ])

        // Assert
        actual
        |> should
        |> be_equal(
          SharedAccess(AllRows(accountable), [
            AllRows(kim),
            AllRows(accountable),
            AllRows(kim),
          ]),
        )
        |> or_fail_with(
          "Expected the operation to preserve reader order and distinct authorities of the same person",
        )
      },
    ),
    it("permit two readers who qualify through distinct roles", fn() {
      // Arrange
      let predicates = audience()

      // Act
      let actual = apply_item(predicates, "lee", ["support", "finance"])

      // Assert
      actual
      |> should
      |> be_equal(Visible)
      |> or_fail_with(
        "Expected the operation to permit two readers who qualify through distinct roles",
      )
    }),
    it("exclude an item open to only one of two readers", fn() {
      // Arrange
      let predicates = audience()

      // Act
      let actual = apply_item(predicates, "lee", ["finance"])

      // Assert
      actual
      |> should
      |> be_equal(Hidden)
      |> or_fail_with(
        "Expected the operation to exclude an item open to only one of two readers",
      )
    }),
    it("exclude an item when the second reader cannot see it", fn() {
      // Arrange
      let predicates = audience()

      // Act
      let actual = apply_item(predicates, "lee", ["support"])

      // Assert
      actual
      |> should
      |> be_equal(Hidden)
      |> or_fail_with(
        "Expected the operation to exclude an item when the second reader cannot see it",
      )
    }),
    it("exclude an item when the audience was denied", fn() {
      // Arrange
      let predicates = NoAudience("missing authority")

      // Act
      let actual = apply_item(predicates, "lee", ["finance", "support"])

      // Assert
      actual
      |> should
      |> be_equal(Hidden)
      |> or_fail_with(
        "Expected the operation to exclude an item when the audience was denied",
      )
    }),
    it("require the audience even for matching ownership", fn() {
      // Arrange
      let policy = rules() |> allow(owner(), to: permission(Read))
      let actor = Actor(ForPerson(Principal("lee", "lab", ["editor"])), [])
      let predicates = authorize_audience(policy, Read, by: actor, readers: [])

      // Act
      let actual = apply_item(predicates, "lee", ["finance"])

      // Assert
      actual
      |> should
      |> be_equal(Hidden)
      |> or_fail_with(
        "Expected the operation to require the audience even for matching ownership",
      )
    }),
    it("require ownership even for a matching role", fn() {
      // Arrange
      let policy = rules() |> allow(owner(), to: permission(Read))
      let actor = Actor(ForPerson(Principal("lee", "lab", ["editor"])), [])
      let predicates = authorize_audience(policy, Read, by: actor, readers: [])

      // Act
      let actual = apply_item(predicates, "kim", ["editor"])

      // Assert
      actual
      |> should
      |> be_equal(Hidden)
      |> or_fail_with(
        "Expected the operation to require ownership even for a matching role",
      )
    }),
    it("allow a matching owner and role", fn() {
      // Arrange
      let policy = rules() |> allow(owner(), to: permission(Read))
      let actor = Actor(ForPerson(Principal("lee", "lab", ["editor"])), [])
      let predicates = authorize_audience(policy, Read, by: actor, readers: [])

      // Act
      let actual = apply_item(predicates, "lee", ["editor"])

      // Assert
      actual
      |> should
      |> be_equal(Visible)
      |> or_fail_with(
        "Expected the operation to allow a matching owner and role",
      )
    }),
  ])
}

// Evaluate one role-scoped row, as a store would within its query.
fn apply_item(
  audience: AudienceAccess,
  owner: String,
  roles: List(String),
) -> Visibility {
  case audience {
    NoAudience(_) -> Hidden
    SharedAccess(first, readers) ->
      get_visibility(all([first, ..readers], match_item(_, owner, roles)))
  }
}

fn get_visibility(visible: Bool) -> Visibility {
  case visible {
    True -> Visible
    False -> Hidden
  }
}

fn match_item(
  reader: ReaderAccess,
  owner: String,
  roles: List(String),
) -> Bool {
  case reader.actor.authority {
    AsItself(_, _, _) -> False
    ForPerson(person) | StandingInFor(person, _) ->
      match_ownership(reader, person, owner)
      && any(person.roles, contains(roles, _))
  }
}

fn match_ownership(
  reader: ReaderAccess,
  person: Principal,
  owner: String,
) -> Bool {
  case reader {
    AllRows(_) -> True
    OwnedRows(_) -> person.id == owner
  }
}

fn version_tests() -> TestSuite {
  describe("Versioned policy references", [
    it("restore the exact policy from the guide", fn() {
      // Act
      let actual = versions()

      // Assert
      actual
      |> should
      |> be_equal(Ok(Ask(ByPolicy(ReviewPolicyRef("purchase", "spring")))))
      |> or_fail_with(
        "Expected the operation to restore the exact policy from the guide",
      )
    }),
    it("preserve registered versions beside a reviewer matcher", fn() {
      // Arrange
      let reference = ReviewPolicyRef("reviewer", "current")
      let review = create_review_requirement(policy: reference)
      let policy =
        rules()
        |> allow(
          anyone(),
          to: permission(Read)
            |> add_approval(review)
            |> add_approval(ask(answered_by: role("editor"))),
        )

      // Act
      let actual = restore_versions(policy, [reference], [reference])

      // Assert
      actual
      |> should
      |> be_equal(
        Ok(Ask(Outstanding(ByPolicy(reference), AnsweredBy(role("editor"))))),
      )
      |> or_fail_with(
        "Expected the operation to preserve registered versions beside a reviewer matcher",
      )
    }),
    it("reject a retired version without falling back to a reviewer name", fn() {
      // Arrange
      let reference = ReviewPolicyRef("reviewer", "current")
      let review = create_review_requirement(policy: reference)
      let policy =
        rules() |> allow(anyone(), to: permission(Read) |> add_approval(review))

      // Act
      let actual = restore_versions(policy, [reference], [])

      // Assert
      actual
      |> should
      |> be_equal(
        Error(Invalid(
          "Invalid saved authorization rules",
          UnregisteredPolicy(reference),
        )),
      )
      |> or_fail_with(
        "Expected the operation to reject a retired version without falling back to a reviewer name",
      )
    }),
    it("reject the same policy with a different version", fn() {
      // Arrange
      let reference = ReviewPolicyRef("reviewer", "current")
      let review = create_review_requirement(policy: reference)
      let policy =
        rules() |> allow(anyone(), to: permission(Read) |> add_approval(review))

      // Act
      let actual =
        restore_versions(policy, [reference], [
          ReviewPolicyRef("reviewer", "next"),
        ])

      // Assert
      actual
      |> should
      |> be_equal(
        Error(Invalid(
          "Invalid saved authorization rules",
          UnregisteredPolicy(reference),
        )),
      )
      |> or_fail_with(
        "Expected the operation to reject the same policy with a different version",
      )
    }),
    it("reject a different policy with the same version", fn() {
      // Arrange
      let reference = ReviewPolicyRef("reviewer", "current")
      let review = create_review_requirement(policy: reference)
      let policy =
        rules() |> allow(anyone(), to: permission(Read) |> add_approval(review))

      // Act
      let actual =
        restore_versions(policy, [reference], [
          ReviewPolicyRef("other", "current"),
        ])

      // Assert
      actual
      |> should
      |> be_equal(
        Error(Invalid(
          "Invalid saved authorization rules",
          UnregisteredPolicy(reference),
        )),
      )
      |> or_fail_with(
        "Expected the operation to reject a different policy with the same version",
      )
    }),
    it("preserve the saved version when two are available", fn() {
      // Arrange
      let reference = ReviewPolicyRef("reviewer", "current")
      let review = create_review_requirement(policy: reference)
      let policy =
        rules() |> allow(anyone(), to: permission(Read) |> add_approval(review))

      // Act
      let actual =
        restore_versions(policy, [reference], [
          ReviewPolicyRef("reviewer", "next"),
          reference,
        ])

      // Assert
      actual
      |> should
      |> be_equal(Ok(Ask(ByPolicy(reference))))
      |> or_fail_with(
        "Expected the operation to preserve the saved version when two are available",
      )
    }),
    it(
      "reject a retired nested policy even alongside a matching reviewer",
      fn() {
        // Arrange
        let reference = ReviewPolicyRef("reviewer", "current")
        let review = create_review_requirement(policy: reference)
        let policy =
          rules()
          |> allow(
            anyone(),
            to: permission(Read)
              |> add_approval(ask(answered_by: role("editor")))
              |> add_approval(review),
          )

        // Act
        let actual = restore_versions(policy, [reference], [])

        // Assert
        actual
        |> should
        |> be_equal(
          Error(Invalid(
            "Invalid saved authorization rules",
            UnregisteredPolicy(reference),
          )),
        )
        |> or_fail_with(
          "Expected the operation to reject a retired nested policy even alongside a matching reviewer",
        )
      },
    ),
    it("keep a denial alongside a registered policy", fn() {
      // Arrange
      let reference = ReviewPolicyRef("reviewer", "current")
      let review = create_review_requirement(policy: reference)
      let policy =
        rules()
        |> allow(anyone(), to: permission(Read) |> add_approval(review))
        |> deny(anyone(), to: permission(Read))

      // Act
      let actual = restore_versions(policy, [reference], [reference])

      // Assert
      actual
      |> should
      |> be_equal(Ok(Deny("An explicit deny rule applies.")))
      |> or_fail_with(
        "Expected the operation to keep a denial alongside a registered policy",
      )
    }),
    it("reject a policy without a version", fn() {
      // Arrange
      let input =
        "{\"mode\":{\"type\":\"inherits\"},\"entries\":[{\"matcher\":\"any\",\"operation\":\"read\",\"conditions\":[],\"effect\":\"allow\",\"approval\":{\"policy\":\"reviewer\"}}]}"

      // Act
      let actual = load(input)

      // Assert
      actual
      |> should
      |> be_equal(
        Error(Invalid("Invalid saved authorization rules", UnknownApproval)),
      )
      |> or_fail_with(
        "Expected the operation to reject a policy without a version",
      )
    }),
    it("reject an ambiguous policy and matcher object", fn() {
      // Arrange
      let input =
        "{\"mode\":{\"type\":\"inherits\"},\"entries\":[{\"matcher\":\"any\",\"operation\":\"read\",\"conditions\":[],\"effect\":\"allow\",\"approval\":{\"policy\":\"reviewer\",\"version\":\"current\",\"reviewer\":\"editor\"}}]}"

      // Act
      let actual = load(input)

      // Assert
      actual
      |> should
      |> be_equal(
        Error(Invalid("Invalid saved authorization rules", UnknownApproval)),
      )
      |> or_fail_with(
        "Expected the operation to reject an ambiguous policy and matcher object",
      )
    }),
  ])
}

fn restore_versions(
  policy: Rules(Operation),
  saving: List(ReviewPolicyRef),
  loading: List(ReviewPolicyRef),
) -> Result(Verdict, Error(RuleFault)) {
  use names <- try(registry())
  let writer = fold(saving, names, add_review_policy)
  let reader = fold(loading, names, add_review_policy)
  use stored <- try(serialize_rules(policy, using: writer))
  use restored <- try(deserialize_rules(stored, using: reader))
  let actor = Actor(ForPerson(Principal("lee", "lab", ["editor"])), [])
  Ok(authorize_action(restored, actor, Action(Read, "lab", None)))
}

fn audit_tests() -> TestSuite {
  describe("Audit evidence", [
    it("identify the exact grant in the guide", fn() {
      // Arrange
      let actor = Actor(ForPerson(Principal("lee", "lab", ["reviewer"])), [])

      // Act
      let actual = audit()

      // Assert
      actual
      |> should
      |> be_equal(AuditRecord(
        actor,
        Action("read", "lab", None),
        Allow,
        MatchedRule(0, role("reviewer"), []),
      ))
      |> or_fail_with(
        "Expected the operation to identify the exact grant in the guide",
      )
    }),
    it("record the winning denial even under a newer grant", fn() {
      // Arrange
      let policy =
        rules()
        |> deny(role("editor"), to: permission(Read))
        |> allow(anyone(), to: permission(Read))
      let person = Principal("lee", "lab", ["editor"])
      let actor = Actor(ForPerson(person), [])
      let action = Action(Read, "lab", Some("lee"))

      // Act
      let actual = authorize_with_audit(policy, actor, action)

      // Assert
      actual
      |> should
      |> be_equal(AuditRecord(
        actor,
        action,
        Deny("An explicit deny rule applies."),
        MatchedRule(1, role("editor"), []),
      ))
      |> or_fail_with(
        "Expected the operation to record the winning denial even under a newer grant",
      )
    }),
    it("record the exact reviewer rule alongside a weaker grant", fn() {
      // Arrange
      let policy =
        rules()
        |> allow(
          anyone(),
          to: add_approval(permission(Read), ask(answered_by: role("reviewer"))),
        )
        |> allow(anyone(), to: permission(Read))
      let person = Principal("lee", "lab", ["editor"])
      let actor = Actor(ForPerson(person), [])
      let action = Action(Read, "lab", Some("lee"))

      // Act
      let actual = authorize_with_audit(policy, actor, action)

      // Assert
      actual
      |> should
      |> be_equal(AuditRecord(
        actor,
        action,
        Ask(AnsweredBy(role("reviewer"))),
        MatchedRule(1, anyone(), []),
      ))
      |> or_fail_with(
        "Expected the operation to record the exact reviewer rule alongside a weaker grant",
      )
    }),
    it("record both outstanding approvals in decision order", fn() {
      // Arrange
      let policy =
        rules()
        |> allow(
          anyone(),
          to: add_approval(permission(Read), ask(answered_by: role("reviewer"))),
        )
        |> allow(
          role("editor"),
          to: add_approval(permission(Read), ask(answered_by: owner())),
        )
      let person = Principal("lee", "lab", ["editor"])
      let actor = Actor(ForPerson(person), [])
      let action = Action(Read, "lab", Some("lee"))

      // Act
      let actual = authorize_with_audit(policy, actor, action)

      // Assert
      actual
      |> should
      |> be_equal(AuditRecord(
        actor,
        action,
        Ask(Outstanding(AnsweredBy(role("reviewer")), AnsweredBy(owner()))),
        Combined(
          MatchedRule(1, anyone(), []),
          MatchedRule(0, role("editor"), []),
        ),
      ))
      |> or_fail_with(
        "Expected the operation to record both outstanding approvals in decision order",
      )
    }),
    it("distinguish a scope refusal from an unmatched rule", fn() {
      // Arrange
      let policy = rules() |> allow(anyone(), to: permission(Read))
      let person = Principal("lee", "lab", ["editor"])
      let actor = Actor(ForPerson(person), [])
      let action = Action(Read, "other", Some("lee"))

      // Act
      let actual = authorize_with_audit(policy, actor, action)

      // Assert
      actual
      |> should
      |> be_equal(AuditRecord(
        actor,
        action,
        Deny("Supply current authority for this organization."),
        InvalidScope,
      ))
      |> or_fail_with(
        "Expected the operation to distinguish a scope refusal from an unmatched rule",
      )
    }),
    it("identify an unmatched person", fn() {
      // Arrange
      let policy = rules()
      let person = Principal("lee", "lab", ["editor"])
      let actor = Actor(ForPerson(person), [])
      let action = Action(Read, "lab", Some("lee"))

      // Act
      let actual = authorize_with_audit(policy, actor, action)

      // Assert
      actual
      |> should
      |> be_equal(AuditRecord(
        actor,
        action,
        Deny("Add an allow rule for this authority and operation."),
        Unmatched([]),
      ))
      |> or_fail_with("Expected the operation to identify an unmatched person")
    }),
    it("preserve the full path when an intermediary lacks a grant", fn() {
      // Arrange
      let policy = rules() |> allow(role("editor"), to: permission(Read))
      let person = Principal("lee", "lab", ["editor"])
      let actor = Actor(ForPerson(person), [first_ref(), last_ref()])
      let action = Action(Read, "lab", Some("lee"))

      // Act
      let actual = authorize_with_audit(policy, actor, action)

      // Assert
      actual
      |> should
      |> be_equal(AuditRecord(
        actor,
        action,
        Deny("Add an allow rule with through for this agent and operation."),
        Unmatched([first_ref()]),
      ))
      |> or_fail_with(
        "Expected the operation to preserve the full path when an intermediary lacks a grant",
      )
    }),
    it("keep the named delegation rule distinct from the personal grant", fn() {
      // Arrange
      let policy =
        rules()
        |> allow(role("editor"), to: permission(Read))
        |> allow(through(anyone(), bot_ref()), to: permission(Read))
      let person = Principal("lee", "lab", ["editor"])
      let actor = Actor(ForPerson(person), [bot_ref()])
      let action = Action(Read, "lab", Some("lee"))

      // Act
      let actual = authorize_with_audit(policy, actor, action)

      // Assert
      actual
      |> should
      |> be_equal(AuditRecord(
        actor,
        action,
        Allow,
        MatchedRule(0, through(anyone(), bot_ref()), [bot_ref()]),
      ))
      |> or_fail_with(
        "Expected the operation to keep the named delegation rule distinct from the personal grant",
      )
    }),
    it("preserve two distinct stand-in rules naming the same reviewer", fn() {
      // Arrange
      let review = ask(answered_by: role("reviewer"))
      let policy =
        rules()
        |> allow(directly(anyone()), to: add_approval(permission(Read), review))
        |> allow(
          anyone(),
          to: add_approval(when(permission(Read), has_delegation), review),
        )
        |> allow(through(anyone(), reader_ref()), to: permission(Read))
        |> allow(through(anyone(), helper_ref()), to: permission(Read))
      let person = Principal("lee", "lab", [])
      let path = [reader_ref(), helper_ref()]
      let actor = Actor(StandingInFor(person, GrantId("active")), path)
      let action = Action(Read, "lab", Some("lee"))
      // Act
      let actual = authorize_with_audit(policy, actor, action)
      // Assert
      actual
      |> should
      |> be_equal(AuditRecord(
        actor,
        action,
        Ask(Outstanding(review, review)),
        Combined(
          MatchedRule(3, directly(anyone()), []),
          MatchedRule(2, anyone(), path),
        ),
      ))
      |> or_fail_with(
        "Preserve both sources when a stand-in condition independently requires the same reviewer",
      )
    }),
    it("carry one personal review past a separate intermediary review", fn() {
      // Arrange
      let personal = ask(answered_by: owner())
      let link = ask(answered_by: role("reviewer"))
      let policy =
        rules()
        |> allow(anyone(), to: add_approval(permission(Read), personal))
        |> allow(
          through(anyone(), reader_ref()),
          to: add_approval(permission(Read), link),
        )
        |> allow(through(anyone(), helper_ref()), to: permission(Read))
      let person = Principal("lee", "lab", [])
      let actor =
        Actor(StandingInFor(person, GrantId("active")), [
          reader_ref(),
          helper_ref(),
        ])
      let action = Action(Read, "lab", Some("lee"))
      // Act
      let actual = authorize_with_audit(policy, actor, action)
      // Assert
      actual
      |> should
      |> be_equal(AuditRecord(
        actor,
        action,
        Ask(Outstanding(personal, link)),
        Combined(
          MatchedRule(2, anyone(), []),
          MatchedRule(1, through(anyone(), reader_ref()), [reader_ref()]),
        ),
      ))
      |> or_fail_with(
        "The intermediary review must not cause the same inherited rule to be added twice",
      )
    }),
    it("distinguish a default review from a later matching rule", fn() {
      // Arrange
      let reviewer = role("reviewer")
      let review = ask(answered_by: reviewer)
      let policy =
        rules()
        |> allow(anyone(), to: permission(Read))
        |> allow(
          anyone(),
          to: add_approval(when(permission(Read), has_delegation), review),
        )
        |> allow(through(anyone(), helper_ref()), to: permission(Read))
        |> set_agent_default(AsksFirst(reviewer))
      let path = [reader_ref(), helper_ref()]
      let actor =
        Actor(
          StandingInFor(Principal("lee", "lab", []), GrantId("active")),
          path,
        )
      let action = Action(Read, "lab", Some("lee"))
      // Act
      let actual = authorize_with_audit(policy, actor, action)
      // Assert
      actual
      |> should
      |> be_equal(AuditRecord(
        actor,
        action,
        Ask(Outstanding(review, review)),
        Combined(
          DefaultReview(reviewer, [reader_ref()]),
          MatchedRule(1, anyone(), path),
        ),
      ))
      |> or_fail_with("A default review has no matching rule position")
    }),
    it("retain the stand-in grant and inherited owner matcher", fn() {
      // Arrange
      let policy =
        rules()
        |> allow(owner(), to: permission(Read))
        |> set_agent_default(Inherits)
      let person = Principal("lee", "lab", ["editor"])
      let actor = Actor(StandingInFor(person, GrantId("valid")), [bot_ref()])
      let action = Action(Read, "lab", Some("lee"))

      // Act
      let actual = authorize_with_audit(policy, actor, action)

      // Assert
      actual
      |> should
      |> be_equal(AuditRecord(
        actor,
        action,
        Allow,
        MatchedRule(0, owner(), [bot_ref()]),
      ))
      |> or_fail_with(
        "Expected the operation to retain the stand-in grant and inherited owner matcher",
      )
    }),
    it("distinguish fallback review from a matched rule", fn() {
      // Arrange
      let policy =
        rules()
        |> allow(role("editor"), to: permission(Read))
        |> set_agent_default(AsksFirst(role("reviewer")))
      let person = Principal("lee", "lab", ["editor"])
      let actor = Actor(ForPerson(person), [bot_ref()])
      let action = Action(Read, "lab", Some("lee"))

      // Act
      let actual = authorize_with_audit(policy, actor, action)

      // Assert
      actual
      |> should
      |> be_equal(AuditRecord(
        actor,
        action,
        Ask(AnsweredBy(role("reviewer"))),
        DefaultReview(role("reviewer"), [bot_ref()]),
      ))
      |> or_fail_with(
        "Expected the operation to distinguish fallback review from a matched rule",
      )
    }),
    it(
      "record a principal refusal even when a named agent has permission",
      fn() {
        // Arrange
        let policy =
          rules()
          |> deny(anyone(), to: permission(Read))
          |> allow(through(anyone(), bot_ref()), to: permission(Read))
        let person = Principal("lee", "lab", ["editor"])
        let actor = Actor(ForPerson(person), [bot_ref()])
        let action = Action(Read, "lab", Some("lee"))

        // Act
        let actual = authorize_with_audit(policy, actor, action)

        // Assert
        actual
        |> should
        |> be_equal(AuditRecord(
          actor,
          action,
          Deny("An explicit deny rule applies."),
          MatchedRule(1, anyone(), []),
        ))
        |> or_fail_with(
          "Expected the operation to record a principal refusal even when a named agent has permission",
        )
      },
    ),
    it("preserve the source matcher of a path-sensitive personal refusal", fn() {
      // Arrange
      let policy =
        rules()
        |> allow(anyone(), to: permission(Read))
        |> set_agent_default(Inherits)
        |> deny(anyone(), to: when(permission(Read), is_guest))
      let person = Principal("lee", "lab", ["editor"])
      let actor = Actor(ForPerson(person), [guest_ref()])
      let action = Action(Read, "lab", Some("lee"))

      // Act
      let actual = authorize_with_audit(policy, actor, action)

      // Assert
      actual
      |> should
      |> be_equal(AuditRecord(
        actor,
        action,
        Deny("An explicit deny rule applies."),
        MatchedRule(0, anyone(), [guest_ref()]),
      ))
      |> or_fail_with(
        "Expected the operation to preserve the source matcher of a path-sensitive personal refusal",
      )
    }),
    it("keep the sponsors of a self-authorized agent", fn() {
      // Arrange
      let policy = rules() |> allow(itself(worker_ref()), to: permission(Read))
      let person = Principal("lee", "lab", ["editor"])
      let actor = Actor(AsItself(worker_ref(), "lab", [person]), [])
      let action = Action(Read, "lab", Some("lee"))

      // Act
      let actual = authorize_with_audit(policy, actor, action)

      // Assert
      actual
      |> should
      |> be_equal(AuditRecord(
        actor,
        action,
        Allow,
        MatchedRule(0, itself(worker_ref()), []),
      ))
      |> or_fail_with(
        "Expected the operation to keep the sponsors of a self-authorized agent",
      )
    }),
  ])
}

fn reader_ref() -> AgentRef {
  let assert Ok(value) = from_bit_array(<<1:size(128)>>)
  create_agent_ref(value)
}

fn writer_ref() -> AgentRef {
  let assert Ok(value) = from_bit_array(<<2:size(128)>>)
  create_agent_ref(value)
}

fn helper_ref() -> AgentRef {
  let assert Ok(value) = from_bit_array(<<3:size(128)>>)
  create_agent_ref(value)
}

fn other_ref() -> AgentRef {
  let assert Ok(value) = from_bit_array(<<4:size(128)>>)
  create_agent_ref(value)
}

fn scanner_ref() -> AgentRef {
  let assert Ok(value) = from_bit_array(<<5:size(128)>>)
  create_agent_ref(value)
}

fn guest_ref() -> AgentRef {
  let assert Ok(value) = from_bit_array(<<6:size(128)>>)
  create_agent_ref(value)
}

fn bot_ref() -> AgentRef {
  let assert Ok(value) = from_bit_array(<<7:size(128)>>)
  create_agent_ref(value)
}

fn first_ref() -> AgentRef {
  let assert Ok(value) = from_bit_array(<<8:size(128)>>)
  create_agent_ref(value)
}

fn last_ref() -> AgentRef {
  let assert Ok(value) = from_bit_array(<<9:size(128)>>)
  create_agent_ref(value)
}

fn worker_ref() -> AgentRef {
  let assert Ok(value) = from_bit_array(<<10:size(128)>>)
  create_agent_ref(value)
}

fn identity_tests() -> TestSuite {
  describe("Stable agent references", [
    it(
      "reuse the persisted UUID for both the matcher and the public accessor",
      fn() {
        // Act
        let actual = identity(namespace_url)

        // Assert
        actual
        |> should
        |> be_equal(#(
          through(anyone(), create_agent_ref(namespace_url)),
          namespace_url,
        ))
        |> or_fail_with(
          "Expected the operation to reuse the persisted UUID for both the matcher and the public accessor",
        )
      },
    ),
    it("keep a distinct agent reference on a restored actor", fn() {
      // Arrange
      let agent = create_agent_ref(namespace_oid)

      // Act
      let actual = get_agent_id(agent)

      // Assert
      actual
      |> should
      |> be_equal(namespace_oid)
      |> or_fail_with(
        "Expected the operation to keep a distinct agent reference on a restored actor",
      )
    }),
    it("restore the same registered agent binding", fn() {
      // Arrange
      let original = through(anyone(), reader_ref())
      let current = through(anyone(), reader_ref())

      // Act
      let actual = restore_matcher(original, current) |> map(get_agent_default)

      // Assert
      actual
      |> should
      |> be_equal(Ok(NeedsRule))
      |> or_fail_with(
        "Expected the operation to restore the same registered agent binding",
      )
    }),
    it("refuse a different agent under the same matcher name", fn() {
      // Arrange
      let original = through(anyone(), reader_ref())
      let current = through(anyone(), writer_ref())

      // Act
      let actual = restore_matcher(original, current) |> map(get_agent_default)

      // Assert
      actual
      |> should
      |> be_equal(
        Error(Invalid("Invalid saved authorization rules", AgentBindingChanged)),
      )
      |> or_fail_with(
        "Expected the operation to refuse a different agent under the same matcher name",
      )
    }),
    it("refuse a changed self-authority binding", fn() {
      // Arrange
      let original = itself(reader_ref())
      let current = itself(writer_ref())

      // Act
      let actual = restore_matcher(original, current) |> map(get_agent_default)

      // Assert
      actual
      |> should
      |> be_equal(
        Error(Invalid("Invalid saved authorization rules", AgentBindingChanged)),
      )
      |> or_fail_with(
        "Expected the operation to refuse a changed self-authority binding",
      )
    }),
    it("preserve agent identities inside wrapped matchers", fn() {
      // Arrange
      let original = directly(itself(reader_ref()))
      let current = directly(itself(writer_ref()))

      // Act
      let actual = restore_matcher(original, current) |> map(get_agent_default)

      // Assert
      actual
      |> should
      |> be_equal(
        Error(Invalid("Invalid saved authorization rules", AgentBindingChanged)),
      )
      |> or_fail_with(
        "Expected the operation to preserve agent identities inside wrapped matchers",
      )
    }),
    it("reject a plain saved name redefined as an agent", fn() {
      // Arrange
      let original = owner()
      let current = through(anyone(), reader_ref())

      // Act
      let actual = restore_matcher(original, current) |> map(get_agent_default)

      // Assert
      actual
      |> should
      |> be_equal(
        Error(Invalid("Invalid saved authorization rules", AgentBindingChanged)),
      )
      |> or_fail_with(
        "Expected the operation to reject a plain saved name redefined as an agent",
      )
    }),
    it("reject an agent matcher replaced with a plain role", fn() {
      // Arrange
      let original = through(anyone(), reader_ref())
      let current = role("reader")

      // Act
      let actual = restore_matcher(original, current) |> map(get_agent_default)

      // Assert
      actual
      |> should
      |> be_equal(
        Error(Invalid("Invalid saved authorization rules", AgentBindingChanged)),
      )
      |> or_fail_with(
        "Expected the operation to reject an agent matcher replaced with a plain role",
      )
    }),
    it("reject reassignment of a named reviewer", fn() {
      // Arrange
      let who = through(anyone(), reader_ref())
      let replaced = through(anyone(), writer_ref())
      let policy =
        rules()
        |> allow(
          anyone(),
          to: add_approval(permission(Read), ask(answered_by: who)),
        )

      // Act
      let actual = reload_matcher(policy, who, replaced)

      // Assert
      actual
      |> should
      |> be_equal(
        Error(Invalid("Invalid saved authorization rules", AgentBindingChanged)),
      )
      |> or_fail_with(
        "Expected the operation to reject reassignment of a named reviewer",
      )
    }),
    it("reject reassignment of the delegation mode", fn() {
      // Arrange
      let who = through(anyone(), reader_ref())
      let replaced = through(anyone(), writer_ref())
      let policy = rules() |> set_agent_default(AsksFirst(who))

      // Act
      let actual = reload_matcher(policy, who, replaced)

      // Assert
      actual
      |> should
      |> be_equal(
        Error(Invalid("Invalid saved authorization rules", AgentBindingChanged)),
      )
      |> or_fail_with(
        "Expected the operation to reject reassignment of the delegation mode",
      )
    }),
    it("retain malformed UUID evidence", fn() {
      // Arrange
      let input =
        "{\"mode\":{\"type\":\"needs_rule\"},\"entries\":[{\"matcher\":{\"name\":\"reader\",\"agents\":[\"bad\"]},\"operation\":\"read\",\"effect\":\"deny\",\"conditions\":[],\"approval\":null}]}"

      // Act
      let actual = load(input)

      // Assert
      actual
      |> should
      |> be_equal(
        Error(Invalid(
          "Invalid saved authorization rules",
          InvalidAgentId(WrongLength(3)),
        )),
      )
      |> or_fail_with(
        "Expected the operation to retain malformed UUID evidence",
      )
    }),
  ])
}

fn restore_matcher(
  original: Matcher,
  current: Matcher,
) -> Result(Rules(Operation), Error(RuleFault)) {
  let policy = rules() |> deny(original, to: permission(Read))
  reload_matcher(policy, original, current)
}

fn reload_matcher(
  policy: Rules(Operation),
  original: Matcher,
  current: Matcher,
) -> Result(Rules(Operation), Error(RuleFault)) {
  use writer <- try(
    create_rule_names(operations: [#("read", Read)], matchers: [
      #("member", anyone()),
      #("bound", original),
    ]),
  )
  use stored <- try(serialize_rules(policy, using: writer))
  use reader <- try(
    create_rule_names(operations: [#("read", Read)], matchers: [
      #("member", anyone()),
      #("bound", current),
    ]),
  )
  deserialize_rules(stored, using: reader)
}

fn explicit_tests() -> TestSuite {
  describe("Explicit delegation", [
    it("expand the explicit delegation example to the two stated grants", fn() {
      // Arrange
      let key = reader_ref()
      let delegated = through(anyone(), key)
      let expected =
        rules()
        |> allow(role("member"), to: permission(Read))
        |> allow(delegated, to: permission(Read))

      // Act
      let actual = explicit_delegation(key, Read)

      // Assert
      actual
      |> should
      |> be_equal(expected)
      |> or_fail_with(
        "Expected the operation to expand the explicit delegation example to the two stated grants",
      )
    }),
    it("allow an eligible member through the exact registration", fn() {
      // Arrange

      let key = reader_ref()
      let policy = explicit_delegation(key, Read)
      let person = Principal("lee", "lab", ["member"])
      let action = Action(Read, "lab", None)
      let actor = Actor(ForPerson(person), [key])

      // Act
      let actual = authorize_action(policy, actor, action)

      // Assert
      actual
      |> should
      |> be_equal(Allow)
      |> or_fail_with(
        "Expected the operation to allow an eligible member through the exact registration",
      )
    }),
    it(
      "keep the personal permission check for an unrestricted delegation subject",
      fn() {
        // Arrange

        let key = reader_ref()
        let policy = explicit_delegation(key, Read)
        let person = Principal("lee", "lab", [])
        let action = Action(Read, "lab", None)
        let actor = Actor(ForPerson(person), [key])

        // Act
        let actual = authorize_action(policy, actor, action)

        // Assert
        actual
        |> should
        |> be_equal(Deny("Add an allow rule for this authority and operation."))
        |> or_fail_with(
          "Expected the operation to keep the personal permission check for an unrestricted delegation subject",
        )
      },
    ),
    it("refuse an eligible person through a different registration", fn() {
      // Arrange

      let key = reader_ref()
      let policy = explicit_delegation(key, Read)
      let person = Principal("lee", "lab", ["member"])
      let action = Action(Read, "lab", None)
      let actor = Actor(ForPerson(person), [writer_ref()])

      // Act
      let actual = authorize_action(policy, actor, action)

      // Assert
      actual
      |> should
      |> be_equal(Deny(
        "Add an allow rule with through for this agent and operation.",
      ))
      |> or_fail_with(
        "Expected the operation to refuse an eligible person through a different registration",
      )
    }),
    it("withhold permission when an intermediary lacks a grant", fn() {
      // Arrange

      let key = reader_ref()
      let policy = explicit_delegation(key, Read)
      let person = Principal("lee", "lab", ["member"])
      let action = Action(Read, "lab", None)
      let actor = Actor(ForPerson(person), [helper_ref(), key])

      // Act
      let actual = authorize_action(policy, actor, action)

      // Assert
      actual
      |> should
      |> be_equal(Deny(
        "Add an allow rule with through for this agent and operation.",
      ))
      |> or_fail_with(
        "Expected the operation to withhold permission when an intermediary lacks a grant",
      )
    }),
    it(
      "honor denial of a specific delegation for an otherwise eligible member",
      fn() {
        // Arrange

        let key = reader_ref()
        let policy = explicit_delegation(key, Read)
        let person = Principal("lee", "lab", ["member"])
        let action = Action(Read, "lab", None)
        let actor = Actor(ForPerson(person), [key])
        let restricted =
          deny(policy, through(role("member"), key), to: permission(Read))

        // Act
        let actual = authorize_action(restricted, actor, action)

        // Assert
        actual
        |> should
        |> be_equal(Deny("An explicit deny rule applies."))
        |> or_fail_with(
          "Expected the operation to honor denial of a specific delegation for an otherwise eligible member",
        )
      },
    ),
    it("keep an unrelated operation unmatched", fn() {
      // Arrange

      let key = reader_ref()
      let policy = explicit_delegation(key, Read)
      let person = Principal("lee", "lab", ["member"])
      let action = Action(Edit, "lab", None)
      let actor = Actor(ForPerson(person), [key])

      // Act
      let actual = authorize_action(policy, actor, action)

      // Assert
      actual
      |> should
      |> be_equal(Deny("Add an allow rule for this authority and operation."))
      |> or_fail_with(
        "Expected the operation to keep an unrelated operation unmatched",
      )
    }),
  ])
}
