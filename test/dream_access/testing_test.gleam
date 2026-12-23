//// Use the public matcher values with a standard test reporter.

import dream_access.{
  Allow, AnsweredBy, Ask, ByPolicy, Combined, DefaultReview, Deny, InvalidScope,
  MatchedRule, Outstanding, ReviewPolicyRef, Unmatched, anyone, create_agent_ref,
  role,
}
import dream_access/testing.{
  Allowed, Different, Matched, ModeReview, NoMatch, OutOfScope, PolicyRequired,
  Refused, ReviewerRequired, RuleAt, Together, match_basis, match_verdict,
}
import dream_test/matchers.{be_equal, or_fail_with, should}
import dream_test/suite.{type TestSuite}
import dream_test/unit.{describe, it}
import dream_uuid.{namespace_oid, namespace_url}
import snippets/audit.{audit}
import snippets/comparisons.{comparisons}

pub fn tests() -> TestSuite {
  describe("Private comparisons", [
    it("compare both results of the guide without exposing the record", fn() {
      // Act
      let actual = comparisons(audit())

      // Assert
      actual
      |> should
      |> be_equal(#(Matched, Matched))
      |> or_fail_with(
        "Expected the operation to compare both results of the guide without exposing the record",
      )
    }),
    it("hide private denial text", fn() {
      // Arrange
      let actual_value = Deny("private")
      let expected_value = Allow

      // Act
      let actual = match_verdict(actual_value, expected_value)

      // Assert
      actual
      |> should
      |> be_equal(Different(Allowed, Refused))
      |> or_fail_with("Expected the operation to hide private denial text")
    }),
    it("distinguish unequal hidden reasons", fn() {
      // Arrange
      let actual_value = Deny("private")
      let expected_value = Deny("other")

      // Act
      let actual = match_verdict(actual_value, expected_value)

      // Assert
      actual
      |> should
      |> be_equal(Different(Refused, Refused))
      |> or_fail_with(
        "Expected the operation to distinguish unequal hidden reasons",
      )
    }),
    it("compare exact private bindings", fn() {
      // Arrange
      let actual_value = Ask(AnsweredBy(role("secret")))
      let expected_value = Ask(AnsweredBy(role("secret")))

      // Act
      let actual = match_verdict(actual_value, expected_value)

      // Assert
      actual
      |> should
      |> be_equal(Matched)
      |> or_fail_with(
        "Expected the operation to compare exact private bindings",
      )
    }),
    it("keep reviewer and policy shapes without names", fn() {
      // Arrange
      let actual_value =
        Ask(Outstanding(
          AnsweredBy(role("secret")),
          ByPolicy(ReviewPolicyRef("private", "v")),
        ))
      let expected_value = Allow

      // Act
      let actual = match_verdict(actual_value, expected_value)

      // Assert
      actual
      |> should
      |> be_equal(Different(Allowed, Together(ReviewerRequired, PolicyRequired)))
      |> or_fail_with(
        "Expected the operation to keep reviewer and policy shapes without names",
      )
    }),
    it("show the deciding position without the matcher", fn() {
      // Arrange
      let actual_value =
        MatchedRule(2, role("secret"), [create_agent_ref(namespace_url)])
      let expected_value = Unmatched([])

      // Act
      let actual = match_basis(actual_value, expected_value)

      // Assert
      actual
      |> should
      |> be_equal(Different(NoMatch, RuleAt(2)))
      |> or_fail_with(
        "Expected the operation to show the deciding position without the matcher",
      )
    }),
    it("compare exact paths without printing them", fn() {
      // Arrange
      let actual_value = Unmatched([create_agent_ref(namespace_oid)])
      let expected_value = Unmatched([create_agent_ref(namespace_url)])

      // Act
      let actual = match_basis(actual_value, expected_value)

      // Assert
      actual
      |> should
      |> be_equal(Different(NoMatch, NoMatch))
      |> or_fail_with(
        "Expected the operation to compare exact paths without printing them",
      )
    }),
    it("hide reviewers and paths in a combined decision", fn() {
      // Arrange
      let actual_value =
        Combined(
          MatchedRule(3, anyone(), []),
          DefaultReview(role("secret"), [create_agent_ref(namespace_url)]),
        )
      let expected_value = InvalidScope

      // Act
      let actual = match_basis(actual_value, expected_value)

      // Assert
      actual
      |> should
      |> be_equal(Different(OutOfScope, Together(RuleAt(3), ModeReview)))
      |> or_fail_with(
        "Expected the operation to hide reviewers and paths in a combined decision",
      )
    }),
  ])
}
