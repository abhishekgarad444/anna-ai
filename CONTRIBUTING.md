# Contributing to ANNA AI Cybersecurity Platform

Thank you for helping improve ANNA AI. This project exists to make security knowledge open and accessible — contributions of code, documentation, translations (especially EN/HI assistant content), tests and bug reports are all welcome.

Please read this guide before opening a pull request, and follow the [Code of Conduct](CODE_OF_CONDUCT.md) in all project spaces.

---

## Security-Research Ethics Rules (Read First)

ANNA AI is a defensive, educational tool. These rules are non-negotiable for contributors:

1. **Only test systems you own or are explicitly authorized to test** — in writing, from the system's owner. "It was reachable from the internet" is not authorization.
2. **Never add features designed to scan, probe or attack third-party systems without authorization**, and never weaken the authorization confirmation, scope confirmation, allowlist or SSRF protections.
3. **No fake data.** Never hard-code, fabricate or simulate scan results outside the clearly-labelled Authorized Testing Lab. Lab data must always be marked simulated.
4. **No secrets in the repo.** Never commit API keys, passwords, tokens, `.env` files or real scan data from systems you do not own.
5. **Responsible disclosure.** If you find a vulnerability in ANNA AI itself, follow [SECURITY.md](SECURITY.md) — do not open a public issue.
6. When demonstrating a bug or a check, use your own local test targets (for example a local container or a deliberately vulnerable lab app you run yourself).

Pull requests that violate these rules will be closed.

---

## Development Setup

### Prerequisites

- Python 3.12
- git
- A modern browser (for frontend work)
- Optional: Docker / Docker Compose, Node.js (only as a convenience for frontend syntax checks — the frontend has no build step and no npm dependencies)

### Backend

```bash
git clone https://github.com/<your-org>/anna-ai.git
cd anna-ai

python3.12 -m venv .venv
source .venv/bin/activate        # Windows: .venv\Scripts\activate

pip install -r backend/requirements.txt
cp .env.example .env

cd backend
uvicorn app.main:app --reload --host 0.0.0.0 --port 8000
```

Open http://localhost:8000 and verify `GET http://localhost:8000/health` returns a healthy status.

### Frontend

The frontend is modular vanilla HTML/CSS/JS — there is **no build step**. Edit files under `frontend/` and reload the browser. To preview the frontend standalone:

```bash
npm run dev
# serves frontend/ at http://localhost:5173 via python3 -m http.server
```

Note: standalone preview has no backend, so API-backed features need the full FastAPI server running.

### Docker (alternative)

```bash
cp .env.example .env
docker compose up --build
```

---

## Branch and Pull Request Workflow

1. **Fork** the repository (or create a branch if you have write access).
2. **Create a topic branch** from `main`:
   - `feat/<short-description>` for features
   - `fix/<short-description>` for bug fixes
   - `docs/<short-description>` for documentation
   - `test/<short-description>` for tests
3. **Make small, focused commits** with clear messages, e.g. `fix: re-validate redirect targets against SSRF policy`.
4. **Run the tests** (see below) and make sure CI would pass.
5. **Open a pull request** against `main` and fill in the PR template completely — including the safety checklist (tests pass, no secrets, no fake data, authorization/SSRF rules respected).
6. **Respond to review.** A maintainer will review for correctness, tests and compliance with the ethics and safety rules above. Squash-and-merge is the default once approved.

Keep pull requests scoped to one change where possible. Large, unrelated bundles are hard to review and may be asked to split.

---

## Code Style

### Python (backend)

- Target **Python 3.12**, formatted consistently with the existing codebase.
- Use type hints for new public functions and FastAPI route handlers.
- Validate and sanitize **all** user input at the API boundary. Any new outbound-request code must go through the shared validation/SSRF layer — never fetch a user-supplied URL directly.
- Prefer small, modular check functions (one check = one responsibility) that return structured findings with a severity of Critical, High, Medium, Low or Informational.
- No `print` debugging in committed code; use the project's logging.
- Keep comments honest and useful; do not claim a check does more than it does.

### JavaScript / HTML / CSS (frontend)

- Vanilla JS only — **no frameworks, no build tooling, no new runtime dependencies** without prior discussion in an issue.
- Escape all dynamic output before inserting it into the DOM (use `textContent` or the project's escaping helpers) to prevent XSS.
- Keep modules focused per section/feature, matching the existing SPA structure.
- Support both light and dark themes and the EN/HI language toggle for any new user-facing string (add both translations).

### Documentation

- Markdown, plain and accurate. Never document a feature as doing more than the code actually does.
- Update `CHANGELOG.md` under `Unreleased` for user-visible changes.

---

## Testing Instructions

Backend tests use **pytest**:

```bash
source .venv/bin/activate
pip install -r backend/requirements.txt   # includes pytest for development
cd backend
pytest
```

Guidelines:

- Add or update tests for every behaviour change. Bug fixes should include a regression test that fails without the fix.
- Tests for scanning/check logic must use **local fixtures or mocked responses** — tests must never scan real third-party websites.
- SSRF/validation changes require tests covering private, loopback and link-local addresses, redirect re-validation and malformed URLs.
- Run the full suite before opening a PR; do not mark a PR ready with failing tests.

Frontend sanity checks:

```bash
# index.html should exist and JS files should parse (if Node.js is available)
ls frontend/index.html
node --check frontend/js/*.js   # optional, skip if Node.js is not installed
```

---

## Reporting Bugs and Requesting Features

- Use the GitHub issue templates (bug report / feature request). Blank issues are disabled so reports contain the information maintainers need.
- **Security vulnerabilities:** do **not** use public issues — follow [SECURITY.md](SECURITY.md).

## Questions

Open a discussion or an issue labelled `question`. Be patient and kind — this is a volunteer, open-source project.
