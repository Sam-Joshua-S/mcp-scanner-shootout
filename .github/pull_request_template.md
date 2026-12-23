## What and why

<!-- One concern per PR. Link the issue: Fixes #123 -->

## How it was checked

- [ ] `make check` (ruff, format, mypy, corpus lint) passes
- [ ] `make test-fast` passes (and `make test` if a scanner runner or parser changed)
- [ ] `make reproduce` passes, or the PR adds a new results version and explains why numbers changed

## Integrity checklist

- [ ] No frozen corpus file, flag rule or committed raw log was edited
- [ ] README.md was regenerated with `make report`, not edited by hand
- [ ] New samples (if any) use inert targets only and have a benign twin
- [ ] CHANGELOG.md updated under "Unreleased"
