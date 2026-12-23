//// Framework-independent assertions for rule authors. Compare exact values
//// but expose only the public shape of a mismatch, never authority details.

import dream_access.{
  type Approval, type Basis, type Verdict, Allow, AnsweredBy, Ask, ByPolicy,
  Combined, DefaultReview, Deny, InvalidScope, MatchedRule, Outstanding,
  Unmatched,
}

/// Compare the exact private values and retain only safe failure evidence.
pub type Comparison {
  /// The actual and expected values were equal.
  Matched
  /// Unequal values can have the same summary when private details differ.
  Different(expected: Summary, actual: Summary)
}

/// The parts of a failed expectation safe for shared test output.
pub type Summary {
  /// A direct permit.
  Allowed
  /// A refusal with its reason removed.
  Refused
  /// A matcher-based review.
  ReviewerRequired
  /// A policy-based review.
  PolicyRequired
  /// Both expected or actual requirements.
  Together(first: Summary, second: Summary)
  /// A rule in the checked snapshot, without its subject or actor path.
  RuleAt(position: Int)
  /// Review came from the agent mode.
  ModeReview
  /// No permission matched.
  NoMatch
  /// The authority was invalid in this scope.
  OutOfScope
}

/// Compare a verdict before passing it to a test reporter.
///
/// ### Compare private decisions safely <a href="https://github.com/TrustBound/dream_access/blob/1.0.0/test/snippets/comparisons.gleam"><img align="right" alt="Tested snippet" src="https://img.shields.io/badge/%F0%9F%A7%AA_tested-snippet-lightgreen.svg?style=flat-square"></a>
///
/// ```gleam
/// import dream_access.{type AuditRecord, Allow, MatchedRule, role}
/// import dream_access/testing.{type Comparison, match_basis, match_verdict}
///
/// pub fn comparisons(
///   record: AuditRecord(operation),
/// ) -> #(Comparison, Comparison) {
///   #(
///     match_verdict(record.verdict, Allow),
///     match_basis(record.basis, MatchedRule(0, role("reviewer"), [])),
///   )
/// }
/// ```
pub fn match_verdict(actual: Verdict, expected: Verdict) -> Comparison {
  case actual == expected {
    True -> Matched
    False -> Different(verdict_to_summary(expected), verdict_to_summary(actual))
  }
}

/// Check the exact source of the decision without printing actor details.
///
/// ### Compare private decisions safely <a href="https://github.com/TrustBound/dream_access/blob/1.0.0/test/snippets/comparisons.gleam"><img align="right" alt="Tested snippet" src="https://img.shields.io/badge/%F0%9F%A7%AA_tested-snippet-lightgreen.svg?style=flat-square"></a>
///
/// ```gleam
/// import dream_access.{type AuditRecord, Allow, MatchedRule, role}
/// import dream_access/testing.{type Comparison, match_basis, match_verdict}
///
/// pub fn comparisons(
///   record: AuditRecord(operation),
/// ) -> #(Comparison, Comparison) {
///   #(
///     match_verdict(record.verdict, Allow),
///     match_basis(record.basis, MatchedRule(0, role("reviewer"), [])),
///   )
/// }
/// ```
pub fn match_basis(actual: Basis, expected: Basis) -> Comparison {
  case actual == expected {
    True -> Matched
    False -> Different(basis_to_summary(expected), basis_to_summary(actual))
  }
}

fn verdict_to_summary(verdict: Verdict) -> Summary {
  case verdict {
    Allow -> Allowed
    Deny(_) -> Refused
    Ask(approval) -> approval_to_summary(approval)
  }
}

fn approval_to_summary(approval: Approval) -> Summary {
  case approval {
    AnsweredBy(_) -> ReviewerRequired
    ByPolicy(_) -> PolicyRequired
    Outstanding(first, second) ->
      Together(approval_to_summary(first), approval_to_summary(second))
  }
}

fn basis_to_summary(basis: Basis) -> Summary {
  case basis {
    MatchedRule(position, _, _) -> RuleAt(position)
    DefaultReview(_, _) -> ModeReview
    Unmatched(_) -> NoMatch
    InvalidScope -> OutOfScope
    Combined(first, second) ->
      Together(basis_to_summary(first), basis_to_summary(second))
  }
}
