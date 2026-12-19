# Protected Effect source-revision corpus

This directory freezes exact source blobs from
`fastapi/full-stack-fastapi-template` under its MIT license. The manifest binds
each copy to its upstream repository, path, commit, and Git blob SHA. The
runner recomputes Git object identities before using any source.

The three initial transitions cover:

- an upstream security refactor that adds self-deletion and moves an
  administrative deletion route to an explicit superuser dependency;
- a type-checking refactor that changes formatting and a removed type-ignore
  comment while leaving the two governed `session.delete` handlers unchanged
  at the AST level;
- a release-notes-only commit for which the governed source blob is identical.

The source-level AST oracle is project-maintained and intentionally separate
from Assurance IR and the incremental planner. It supplies exploratory
differential evidence, not blinded independent adjudication. The configured
security meaning of `session.delete` and `get_current_active_superuser` is a
repository-profile assumption. Imported dependency implementations are absent
from this first frozen corpus.

Upstream license: <https://github.com/fastapi/full-stack-fastapi-template/blob/master/LICENSE>

