import dream_access.{type AuditRecord, Allow, MatchedRule, role}
import dream_access/testing.{type Comparison, match_basis, match_verdict}

pub fn comparisons(
  record: AuditRecord(operation),
) -> #(Comparison, Comparison) {
  #(
    match_verdict(record.verdict, Allow),
    match_basis(record.basis, MatchedRule(0, role("reviewer"), [])),
  )
}
