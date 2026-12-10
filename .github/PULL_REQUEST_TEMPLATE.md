## Summary

What does this pull request change, and why?

## Related issue

Closes # (issue number, if applicable)

## Type of change

- [ ] Bug fix
- [ ] New feature
- [ ] Documentation
- [ ] Tests
- [ ] Refactor / maintenance

## How was this tested?

Describe the tests you ran (commands, scenarios) and their results.

## Checklist

- [ ] Tests pass locally (`pytest` in `backend/`) and I added/updated tests for this change where applicable.
- [ ] **No secrets** are included — no API keys, passwords, tokens, real `.env` files or private data.
- [ ] **No fake data** — no fabricated scan results or findings. Simulated data appears only in the Authorized Testing Lab and is clearly labelled simulated.
- [ ] **Authorization / SSRF rules respected** — authorization and scope confirmations, allowlists and SSRF protections (including redirect re-validation) are intact and not weakened. Any new outbound-request code goes through the shared validation/SSRF layer.
- [ ] I only tested against systems I own or am authorized to test.
- [ ] New user-facing strings support the EN/HI language toggle and both light/dark themes (frontend changes).
- [ ] Dynamic output is escaped before DOM insertion (frontend changes).
- [ ] Documentation and `CHANGELOG.md` (Unreleased) are updated for user-visible changes.
- [ ] I have read `CONTRIBUTING.md` and follow the Code of Conduct.
