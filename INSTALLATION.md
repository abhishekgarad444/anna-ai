# Installation Guide — ANNA AI Cybersecurity Platform

This guide covers installing ANNA AI on Linux and PC (Windows/macOS notes included), running it with Docker, configuring environment variables, installing the Android PWA, and troubleshooting common problems.

---

## 1. Prerequisites

### Linux / PC

| Requirement | Notes |
| --- | --- |
| **Python 3.12** | Required for the backend. Check with `python3 --version`. |
| **pip** | Python package installer, normally bundled with Python. |
| **venv** | Python virtual environments. On Debian/Ubuntu: `sudo apt install python3.12-venv`. |
| **git** | To clone the repository. |
| **Modern browser** | Chrome, Edge, Firefox or Safari. The frontend is vanilla HTML/CSS/JS — **no Node.js and no build step are required**. |
| **Network access** | Needed to reach the websites you scan and to download Python packages. |

### Optional

- **Docker** (Engine 24+) and **Docker Compose** (v2) — for container deployment.
- **Nmap**, **OWASP ZAP**, **Wireshark/tshark**, **Metasploit Framework** — only if you want the guarded integrations; ANNA AI works fully without them and reports them as unavailable on the integrations status endpoint.

### Check your Python version

```bash
python3 --version
# Python 3.12.x
```

On Windows, use `py -3.12 --version` and install Python 3.12 from [python.org](https://www.python.org/downloads/) if needed (tick "Add python.exe to PATH" during setup).

---

## 2. Local Installation (venv + pip)

```bash
# 1. Clone the repository
git clone https://github.com/<your-org>/anna-ai.git
cd anna-ai

# 2. Create a virtual environment
python3.12 -m venv .venv

# 3. Activate it
source .venv/bin/activate          # Linux / macOS
# .venv\Scripts\activate           # Windows (cmd / PowerShell)

# 4. Install backend dependencies
pip install --upgrade pip
pip install -r backend/requirements.txt

# 5. Create your environment file
cp .env.example .env               # defaults work out of the box

# 6. Run the server
cd backend
uvicorn app.main:app --host 0.0.0.0 --port 8000
```

You should see uvicorn start and report it is listening on port 8000.

### Verify the installation

- Health check: open or request `http://localhost:8000/health` — it should return a healthy status JSON.
- Web app: open **http://localhost:8000** in your browser. The Dashboard should load.

### Development mode

Add `--reload` to the uvicorn command to auto-restart on backend code changes:

```bash
uvicorn app.main:app --reload --host 0.0.0.0 --port 8000
```

The frontend has no build step — edit files under `frontend/` and hard-refresh the browser (Ctrl+Shift+R).

---

## 3. Docker Installation

### Using Docker Compose (recommended)

```bash
git clone https://github.com/<your-org>/anna-ai.git
cd anna-ai

cp .env.example .env

docker compose up --build       # build and start
# docker compose up -d --build  # or run detached
```

Open **http://localhost:8000**.

Useful commands:

```bash
docker compose ps               # status
docker compose logs -f          # follow logs
docker compose down             # stop (data volume is preserved)
docker compose down -v          # stop AND delete the data volume (removes the database)
```

The Compose setup:

- Builds the image from the project `Dockerfile`.
- Publishes port **8000:8000**.
- Loads configuration from `.env` (`env_file`).
- Mounts a named volume for **data persistence**, so the SQLite database survives container restarts.

### Using Docker directly

```bash
docker build -t anna-ai .
docker run -d --name anna-ai -p 8000:8000 --env-file .env -v anna-ai-data:/app/backend/data anna-ai
```

---

## 4. Environment Variables

Configuration is read from `.env` (copy `.env.example`). All variables use the `ANNA_AI_` prefix. **Never commit a real `.env` or real API keys to git** — `.env` is already in `.gitignore`.

| Variable | Default | Description |
| --- | --- | --- |
| `ANNA_AI_HOST` | `0.0.0.0` | Interface the server binds to. Use `127.0.0.1` to accept local connections only. |
| `ANNA_AI_PORT` | `8000` | Port the server listens on. |
| `ANNA_AI_DATABASE_PATH` | `data/anna_ai.db` | SQLite database file path (relative to the backend working directory, or absolute). In Docker this should point inside the mounted data volume. |
| `ANNA_AI_AI_PROVIDER` | _(empty)_ | Optional external AI provider name for the Security Assistant. **Empty = fully offline, rule-based assistant.** |
| `ANNA_AI_AI_API_KEY` | _(empty)_ | API key for the optional provider. Leave empty for offline mode. Treat as a secret. |
| `ANNA_AI_AI_API_BASE` | _(empty)_ | Base URL of the optional provider's API. Leave empty for offline mode. |
| `ANNA_AI_AI_MODEL` | _(empty)_ | Model identifier for the optional provider. Leave empty for offline mode. |
| `ANNA_AI_SCAN_TIMEOUT_SECONDS` | `10` | Timeout (seconds) for outbound requests made by scanners/checks. |
| `ANNA_AI_RATE_LIMIT_PER_MINUTE` | `30` | Maximum API requests per client per minute. |
| `ANNA_AI_LAB_MODE` | _(see `.env.example`)_ | Controls the Authorized Testing Lab. Lab content is always simulated and clearly labelled, regardless of this setting. |

After changing `.env`, restart the server (or `docker compose up -d` to recreate the container).

---

## 5. Android PWA Installation

ANNA AI is a Progressive Web App — no app store or APK is needed.

1. Start ANNA AI on a machine reachable from your phone (same Wi-Fi network, using the machine's LAN IP, e.g. `http://192.168.1.10:8000`, with `ANNA_AI_HOST=0.0.0.0`), or use your deployed instance over HTTPS.
2. Open the URL in **Chrome on Android**.
3. Tap the **⋮ menu → "Add to Home screen"** (or tap **Install app** if Chrome shows the install prompt/banner).
4. Confirm the name **ANNA AI** and tap **Add / Install**.
5. Launch ANNA AI from your home screen — it opens full-screen like a native app and caches its shell for fast loading.

> Note: Some browsers only offer PWA installation over HTTPS or `localhost`. If the install option does not appear on a plain-HTTP LAN address, you can still use ANNA AI normally in the browser tab, or put it behind an HTTPS reverse proxy.

On desktop Chrome/Edge, the same install is available from the install icon in the address bar.

---

## 6. Troubleshooting

| Problem | Likely cause & fix |
| --- | --- |
| `python3.12: command not found` / wrong version | Install Python 3.12. On Debian/Ubuntu check `apt` / the deadsnakes PPA; on Windows install from python.org and use `py -3.12`. |
| `ensurepip is not available` / venv creation fails | Install the venv package: `sudo apt install python3.12-venv`, then recreate `.venv`. |
| `pip install` fails or is very slow | Upgrade pip (`pip install --upgrade pip`), check your network/proxy, and retry. Make sure the venv is activated (prompt shows `(.venv)`). |
| `Address already in use` on port 8000 | Another process is using port 8000. Stop it, or choose another port: set `ANNA_AI_PORT=8001` and run uvicorn with `--port 8001`. |
| `ModuleNotFoundError` when starting uvicorn | Dependencies were installed into a different environment. Activate `.venv` and re-run `pip install -r backend/requirements.txt`; start uvicorn from the `backend/` directory. |
| Browser shows a blank page / old version | Hard-refresh (Ctrl+Shift+R). The PWA caches its shell — if it persists, clear the site's data in browser settings and reload. |
| `GET /health` works but scans fail with network errors | The server cannot reach the target (firewall, proxy, DNS). Check outbound connectivity from the server machine. Scans of private/loopback addresses are **blocked by design** (SSRF protection) — scan a public URL you own instead. |
| Scan rejected with an authorization error | Both authorization and scope confirmations are required. In the API, send `authorization_confirmed: true` **and** `scope_confirmed: true`; in the UI, tick both boxes. Only scan systems you own or are authorized to test. |
| `429 Too Many Requests` | You hit the rate limit (`ANNA_AI_RATE_LIMIT_PER_MINUTE`, default 30/min). Wait a minute, or raise the value in `.env` for local development and restart. |
| Docker: container exits immediately | Run `docker compose logs` to see the error. Common causes: an invalid `.env` value, or port 8000 already in use on the host. |
| Docker: data lost after rebuild | Use `docker compose down` **without** `-v` — the `-v` flag deletes the data volume and the SQLite database with it. |
| Integrations show "unavailable" | Expected unless the tool (Nmap/ZAP/tshark/Metasploit) is installed and on the PATH of the machine/container running the backend. Check `GET /api/integrations/status`. |
| AI Assistant gives only rule-based answers | Expected in offline mode. To use an external provider, set `ANNA_AI_AI_PROVIDER`, `ANNA_AI_AI_API_KEY`, `ANNA_AI_AI_API_BASE` and `ANNA_AI_AI_MODEL` in `.env` and restart. |

---

## 7. Updating

```bash
git pull
source .venv/bin/activate
pip install -r backend/requirements.txt
# restart uvicorn — or, with Docker:
docker compose up --build -d
```

Your SQLite database (scan history, findings, monitoring jobs) is preserved across updates as long as you keep the same `ANNA_AI_DATABASE_PATH` / Docker volume. Back it up before major upgrades.
