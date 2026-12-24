# Contributing to Dream Access

Read [AGENTS.md](AGENTS.md) and [STANDARDS.md](STANDARDS.md) before changing code. Use a feature or fix branch from the current release branch. Include the issue ID in the commit scope, explain why the change matters and group related commits in a labeled pull request.

## Checks

Install the versions in [CI](.github/workflows/ci.yml), Python with tomllib, Make and jq. Run `gleam deps download` and `make check`. The build treats warnings as errors, checks all source lines with Dream Test, verifies public examples and builds the documentation.

After building documentation, `make check` verifies local page links and section targets in the rendered guides. To repeat that check, run `gleam docs build` followed by `python3 scripts/check-guide-links.py`. Give each contents link a matching HTML anchor in the guide. Gleam leaves Markdown headings without IDs.

A feature branch with a release-only Git pin must supply its actual review target. Save the JSON from `gh pr view --json title,body,labels` in `build/pull_request.json` and run `BASE=origin/release/1.0.0 PULL_REQUEST=build/pull_request.json make check`. Before opening a PR, use your proposed title, body and labels in that file. Use the same flags with `gleam run -m our_standards -- --base=origin/release/1.0.0 --pull-request=build/pull_request.json` to regenerate the standards files. Check the resulting changes into Git.

Run `python3 scripts/verify-checks.py` after a successful check to exercise the failure paths in a disposable copy. It changes an expectation, makes a README example stale, checks that agent names cannot impersonate typed references, and exposes an internal type. Each must stop the build at the expected check.

The standalone [consumer](scripts/consumer/test/access_consumer_test.gleam) has its own manifest. Run `python3 scripts/check-consumer.py` from the package root or use `make check`. It builds the current checkout as a dependency, checks the resolved package graph for Dream Agent and web packages, and exercises public rules, delegated agents, shared readers, review-policy references, saved rules and verdict comparisons. The failure fixtures also check a raw agent name in that consumer and contaminated locks.

Before publication, verify the Dream Standards package level and shared-error registration separately. Record consumer results and the dependency graph against that release candidate.

## Tested snippets

Keep examples in test/snippets and exercise them through Dream Test. Copy the formatted example into the guide and doc comments. Run `gleam run -m dream_snippets` to check for drift.

## Review

Dream Quality generates instructions from Dream Standards. Never edit the generated sections by hand. Complete the generated checklist and review the actual CI run before merging. The Git dependency on Dream Quality is pinned only for development of this release. Replace it with a Hex dependency before publishing.
