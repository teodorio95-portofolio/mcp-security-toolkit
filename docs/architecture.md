# Architecture & design decisions

## Why MCP

The rest of this portfolio is a pile of excellent CLI tools (Trivy, Gitleaks,
Semgrep, Checkov, Falco…). [MCP](https://modelcontextprotocol.io) — the Model
Context Protocol — is the standard way to expose tools to an LLM. Wrapping the
scanners as MCP tools turns *"a human runs a scan and pastes the output"* into
*"an agent calls a tool and reasons over structured findings."* That is the
whole point of project #6: make the portfolio's security tooling
**agent-accessible**.

## Why a local server (free & reproducible)

The same constraint as every other repo in the portfolio: **no cloud bill, fully
reproducible on a laptop.**

- The server is plain Python managed by [uv](https://docs.astral.sh/uv/) —
  `make up` creates the venv and installs everything in seconds.
- It speaks MCP over **stdio**, so there is no port to expose, no daemon to run,
  no auth to configure. The client spawns the process and talks to it over
  stdin/stdout.
- Every client option documented in the README is **free**: the MCP Inspector
  (no model at all), a local Ollama model, or Claude's single free connector.

## Why FastMCP

`FastMCP` (shipped in the official `mcp` Python SDK) lets a plain Python function
become an MCP tool with a single `@mcp.tool()` decorator. The function's type
hints become the tool's input schema and its docstring becomes the tool
description the model sees — so the documentation *is* the contract. No
boilerplate request/response plumbing.

## Tool design

Two tools ship today:

| Tool | Wraps | Why it's useful to an agent |
|------|-------|-----------------------------|
| `trivy_fs_scan` | `trivy fs --format json` | CVEs in dependencies / OS packages, machine-readable |
| `gitleaks_scan` | `gitleaks dir --report-format json` | Hard-coded secrets, machine-readable |

Design rules each tool follows:

- **Return JSON, not text.** The agent gets structured findings to reason over,
  not CLI output to scrape.
- **Fail loudly and clearly.** If a scanner binary is missing, `_require` raises
  a message that tells the user exactly what to install. Paths are resolved and
  existence-checked up front.
- **"Findings" is a success, not an error.** Gitleaks exits non-zero when it
  finds leaks; we pass `--exit-code 0` and key off the report file, so a clean
  scan and a scan-with-findings are both handled as successful runs.
- **Bounded runtime.** Every scan has a timeout so a wedged scanner can't hang
  the client indefinitely.

The scanners are looked up on `PATH` at call time rather than vendored, keeping
the Python package tiny and letting you use whatever scanner version you already
trust.

## The three ways to drive it

1. **MCP Inspector (no AI, free).** A browser UI that lists the tools and lets
   you call them by hand — the fastest way to prove the server works, with no
   model and no API key. `make inspect`.
2. **Local LLM via Ollama (free).** A tool-calling model (e.g. `qwen2.5:7b`)
   driven by `ollmcp` or Cline calls the tools and summarises results — entirely
   on your own hardware.
3. **Claude (free tier = 1 connector).** Added as a single local stdio
   connector via `claude mcp add` or `claude_desktop_config.json`.

## How it fits the portfolio

- It consumes the **same open-source scanners** as project #2
  (devsecops-pipeline) — Trivy and Gitleaks — but exposes them to an *agent*
  instead of a CI pipeline. CI gates the build; this gates an LLM's reasoning on
  real findings.
- It can be pointed at any of the other repos (e.g. scan
  [secure-k8s-lab](../secure-k8s-lab)'s manifests, or this repo itself) to
  produce findings on demand.

## Mirroring to GitLab

Like every repo in the portfolio, GitHub is the source of truth and a GitHub
Actions workflow (`.github/workflows/mirror-to-gitlab.yml`) mirrors every branch
and tag to `gitlab.com/teodorio95/mcp-security-toolkit`. This repo adds
`workflow_dispatch` so the mirror can also be triggered manually from the Actions
tab, not only on push.

## Extending it

Adding a scanner is one function: write a thin wrapper, decorate it with
`@mcp.tool()`, return JSON. Natural next tools — `semgrep_scan` (SAST),
`checkov_scan` (IaC), `trivy_image_scan` (container images) — mirror the
scanners already used in project #2.
