# Installation

MCPAudit is not published to PyPI or a container registry yet. Install it from
a checkout of this repository.

| Component | Needs |
|---|---|
| CLI (scan, reports, rules, history, vulnerability DB) | Python 3.12 or 3.13 |
| Local API and dashboard (`mcpaudit serve`) | the `server` extra; Node.js 22 once, to build the dashboard |
| AI explanations (`mcpaudit explain`) | the `ai` extra and Claude API credentials (optional, off by default; [AI.md](AI.md)) |

Supported platforms: Linux and macOS. Windows is not tested.

## Linux and macOS

With [uv](https://docs.astral.sh/uv/) (it can also install Python 3.12 for you):

```bash
git clone <repository-url> mcpaudit && cd mcpaudit
uv tool install .                     # CLI only
uv tool install '.[server]'           # CLI + API/dashboard
uv tool install '.[server,ai]'        # everything
mcpaudit version
```

With pipx or pip (Python 3.12+ already installed):

```bash
pipx install '.[server]'
# or, inside a virtual environment:
python3.12 -m venv .venv && . .venv/bin/activate && pip install '.[server]'
```

To install the exact dependency versions the project is tested with, export
them from the lock file with hashes and install the package without resolving:

```bash
uv export --frozen --no-dev --extra server --no-emit-project -o requirements.txt
pip install --require-hashes -r requirements.txt
pip install --no-deps .
```

### Dashboard

The dashboard build output is not committed. Build it once before installing
with the `server` extra (the wheel includes it when it exists):

```bash
(cd frontend && npm ci --ignore-scripts && npm run build)
uv tool install --reinstall '.[server]'
mcpaudit serve            # http://127.0.0.1:8765
```

Without a build, the API works and `/` explains how to build the dashboard.

### Data locations

The history database and the offline vulnerability database live in
`$MCPAUDIT_HOME`, or `$XDG_DATA_HOME/mcpaudit`, or `~/.local/share/mcpaudit`.
The directory is created with mode 0700 and the database file with 0600.
See [CLI.md](CLI.md#data-locations).

## Docker

The image contains the CLI, the API and the built dashboard. The AI extra is
not included unless you ask for it.

```bash
docker build -t mcpaudit .
docker build -t mcpaudit:ai --build-arg EXTRAS=server,ai .   # optional
```

Scan a directory (mounted read-only; the scanner needs no network):

```bash
docker run --rm --network none -v "$PWD:/scan:ro" mcpaudit scan /scan
docker run --rm --network none -v "$PWD:/scan:ro" -v "$PWD/out:/out" mcpaudit scan /scan -f sarif -o /out/mcpaudit.sarif
```

Inside a container the history database is in the `/data` volume and is
discarded with `--rm`. Add `-v mcpaudit-data:/data` to keep it, or `--no-save`
to skip it.

Run the API and dashboard. Inside the container the server listens on
`0.0.0.0`, so a token is mandatory, and the server refuses to start without
one (exit code 2). Publish the port on loopback only:

```bash
docker run --rm -e MCPAUDIT_API_TOKEN="$(openssl rand -hex 24)" \
  -v mcpaudit-data:/data -p 127.0.0.1:8765:8765 mcpaudit
```

To reach it under another host name, add that name to
`MCPAUDIT_ALLOWED_HOSTS`. If you expose it beyond your machine, put it behind
a TLS-terminating reverse proxy; see [API.md](API.md).

Image properties:

* Multi-stage build: Node builds the dashboard, then uv builds the wheel and
  exports the locked dependency set, and the runtime stage installs both with
  `pip --require-hashes`.
* It runs as the non-root user `10001` with `/data` (mode 0700) as its home and
  working directory.
* Base images (`node:22-slim`, `python:3.12-slim`) are pinned by tag.
  Dependabot proposes updates. For fully reproducible builds, pin them by
  digest in your own mirror.

## Uninstall

```bash
uv tool uninstall mcpaudit        # or: pipx uninstall mcpaudit
rm -rf ~/.local/share/mcpaudit    # history and vulnerability database, if you want them gone
```
