import dream_access.{type Approval, ReviewPolicyRef, create_review_requirement}

pub fn policy() -> Approval {
  create_review_requirement(policy: ReviewPolicyRef("editorial", "v2"))
  // -> ByPolicy(ReviewPolicyRef("editorial", "v2"))
}
