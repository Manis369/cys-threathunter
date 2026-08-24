# CodeSentinel

**An agentic AI vulnerability scanner for GitHub repositories.** CodeSentinel clones a repo, runs it through established open-source static-analysis tools *and* LLM-based semantic security review (Anthropic Claude and/or OpenAI GPT, with automatic fallback between them), validates every finding with an independent LLM-as-judge pass, generates specific remediation guidance, and produces a Markdown + JSON report.

It was built to answer a simple question honestly: *"is this repo safe?"* — using a hybrid approach, because pure static analysis misses business-logic and context-dependent flaws, and pure LLM analysis hallucinates and misses known-CVE issues that deterministic tools catch reliably.

> **Running this on Azure ML Studio / JupyterLab?** Jump to [section 5](#5-running-in-azure-ml-studio--jupyterlab) for compute-instance setup, Azure Key Vault key storage, managed-VNet networking notes, and an interactive notebook.

---

## 1. How it works

```
                         ┌─────────────────────────┐
                         │   git clone (shallow)    │
                         │   --repo-url / --branch  │
                         └────────────┬─────────────┘
                                      │
                         ┌────────────▼─────────────┐
                         │      File discovery       │
                         │  (language/size filters)  │
                         └────────────┬─────────────┘
                                      │
                ┌─────────────────────┼─────────────────────┐
                │                     │                     │
     ┌──────────▼─────────┐ ┌────────▼─────────┐ ┌─────────▼──────────┐
     │  Static analysis    │ │  LLM code analysis│ │ (both run against  │
     │  Semgrep / Bandit /  │ │  Claude and/or    │ │  the same file set,│
     │  Gitleaks / pip-audit│ │  GPT, per-file/   │ │  concurrently)      │
     │  / npm audit         │ │  chunk, with      │ │                     │
     │                       │ │  static findings  │ │                     │
     │                       │ │  as context        │ │                     │
     └──────────┬───────────┘ └────────┬──────────┘ └─────────────────────┘
                │                       │
                └───────────┬───────────┘
                            │
                 ┌──────────▼──────────┐
                 │   Deduplication      │  (collapse corroborating findings)
                 └──────────┬──────────┘
                            │
                 ┌──────────▼──────────┐
                 │   LLM-as-judge        │  independent, cross-provider
                 │   CONFIRMED /         │  validation of every finding
                 │   REJECTED /          │  (catches false positives from
                 │   NEEDS_REVIEW        │  both static tools and the LLM)
                 └──────────┬──────────┘
                            │
                 ┌──────────▼──────────┐
                 │  Recommendation agent │  remediation guidance + fix
                 │  (CONFIRMED/REVIEW)   │  snippet for actionable findings
                 └──────────┬──────────┘
                            │
                 ┌──────────▼──────────┐
                 │  Markdown + JSON       │
                 │  report                │
                 └────────────────────────┘
```

**Provider fallback**: every LLM call goes through `LLMRouter` (`agents/llm_providers.py`). If the primary provider (configurable) fails after its retries are exhausted — outage, deprecated model, exhausted quota — the router automatically retries the request against the secondary provider before giving up. This applies independently at every stage (analysis, judging, recommendations).

**LLM-as-judge**: this is the noise-reduction layer that makes the report trustworthy enough to act on. Static tools produce false positives; LLMs occasionally hallucinate. Every single finding — regardless of where it came from — is re-reviewed by an LLM that sees the actual surrounding code and independently decides `CONFIRMED`, `REJECTED`, or `NEEDS_REVIEW`, and can re-rate severity. Where both providers are configured, the judge preferentially uses the *other* provider from whichever produced the finding, so two independently-trained models cross-check each other.

---

## 2. Project structure

```
codesentinel/
├── main.py                        # CLI entry point
├── config.py                      # Settings loaded from .env (+ optional Azure Key Vault)
├── requirements.txt
├── requirements-azure.txt         # optional: Azure Key Vault, notebook extras
├── setup_azureml.sh                # one-shot setup for Azure ML compute instances
├── .env.example                   # copy to .env and fill in
├── Dockerfile
├── pytest.ini / conftest.py
│
├── notebooks/
│   └── codesentinel_quickstart.ipynb  # interactive Azure ML / JupyterLab walkthrough
│
├── agents/
│   ├── llm_providers.py           # Anthropic + OpenAI clients, router, fallback
│   ├── prompts.py                 # System/user prompt templates (analyzer, judge, recommender)
│   ├── code_analyzer_agent.py     # LLM security-analysis agent (per file/chunk)
│   ├── judge_agent.py             # LLM-as-judge validation agent
│   ├── recommendation_agent.py    # Remediation-guidance agent
│   └── orchestrator.py            # Wires the whole pipeline together
│
├── scanners/
│   ├── repo_manager.py            # git clone + file discovery
│   ├── language_detect.py         # extension → language, ignore rules
│   └── static_scanners.py         # Semgrep / Bandit / Gitleaks / dependency audit wrappers
│
├── models/
│   └── schemas.py                 # Pydantic models: Finding, ScanReport, ScanSummary, ...
│
├── reporting/
│   ├── markdown_report.py
│   └── json_report.py
│
├── utils/
│   ├── logger.py
│   └── dedupe.py
│
├── ci/
│   └── github-actions-security-scan.yml.example
│
└── tests/
    ├── test_llm_providers.py      # JSON-extraction unit tests
    ├── test_dedupe.py
    ├── test_repo_manager.py
    └── vulnerable_sample_app/     # intentionally vulnerable Flask app for smoke-testing
```

---

## 3. Prerequisites

- **Python 3.10+**
- **git** on your `PATH`
- At least one of: an **Anthropic API key**, an **OpenAI API key** (both, strongly recommended — see below)
- Optional, for the full hybrid scan (recommended, but each degrades gracefully if missing):
  - `semgrep` and `bandit` — installed automatically via `requirements.txt`
  - `gitleaks` — a standalone binary, see [Installing gitleaks](#installing-gitleaks) below
  - `npm` — only needed if you want dependency-CVE auditing for Node/JS repos (`npm audit`)

**Why configure both LLM providers?** With only one key set, CodeSentinel still runs fine, but you lose (a) automatic fallback if that provider has an outage or bad response, and (b) cross-vendor independence in the LLM-as-judge step (the judge falls back to using the same model in a different role, which is still useful but a weaker check than an independently-trained model).

---

## 4. Installation

```bash
git clone <this-repo-url> codesentinel
cd codesentinel

python3 -m venv .venv
source .venv/bin/activate        # Windows: .venv\Scripts\activate

pip install -r requirements.txt

cp .env.example .env
# now edit .env and fill in your API keys (see section 6)
```

### Installing gitleaks

`gitleaks` is a Go binary, not a pip package. Install it with one of:

```bash
# macOS
brew install gitleaks

# Linux (manual binary download — adjust version/arch as needed)
curl -sSL https://github.com/gitleaks/gitleaks/releases/download/v8.21.2/gitleaks_8.21.2_linux_x64.tar.gz \
  | tar -xz -C /usr/local/bin gitleaks

# Go toolchain
go install github.com/gitleaks/gitleaks/v8@latest
```

If `gitleaks` isn't installed, CodeSentinel logs a warning and simply skips secret-scanning — it does not fail the run. The same is true for `semgrep`, `bandit`, `pip-audit`, and `npm` if any are missing.

---

## 5. Running in Azure ML Studio / JupyterLab

CodeSentinel runs unmodified in an Azure ML compute instance's JupyterLab — it's a plain Python
package, no Azure-specific runtime required. This section covers the parts that are genuinely
different on Azure ML: one-shot setup, secure key storage, networking, an interactive notebook,
and where output should live.

### 5.1 Setup

Open a **Terminal** tab in JupyterLab on your compute instance (Notebooks → Terminal, or the
terminal icon in the Azure ML Studio Compute page):

```bash
git clone <this-repo-url> codesentinel
cd codesentinel
bash setup_azureml.sh
```

`setup_azureml.sh` creates an **isolated virtual environment at `./.venv`** (deliberately not the
compute instance's shared `azureml_py3xx` conda environment — Studio and other notebooks on the
instance depend on that one, and pinning CodeSentinel's dependencies into it risks version
conflicts that break things unrelated to this project), installs `requirements.txt` +
`requirements-azure.txt` into it, downloads the `gitleaks` binary (no `brew`/`apt` package exists
for it, and compute instances don't reliably have `sudo`), and registers `./.venv` as a dedicated
**Python (codesentinel)** Jupyter kernel so it's selectable from the kernel picker — no manual
activation needed inside the notebook. Re-running the script is safe (it reuses the existing
`.venv`). For terminal use, activate it the normal way first: `source .venv/bin/activate`.

### 5.2 Storing API keys: `.env` vs. Azure Key Vault

A local `.env` file (section 4/6) works fine on a compute instance you don't share. If the
compute instance or this notebook *is* shared with teammates, prefer **Azure Key Vault** instead
— no key material then needs to sit in a file on shared disk:

1. In your Azure ML workspace's resource group, create (or reuse) a Key Vault, and store your
   keys as secrets named `anthropic-api-key`, `openai-api-key`, and (if scanning private repos)
   `github-token`.
2. Grant the compute instance's **managed identity** (Studio → Compute → your instance →
   Identity tab) the **Key Vault Secrets User** role on that vault.
3. Set `AZURE_KEY_VAULT_URL=https://<your-vault-name>.vault.azure.net/` in `.env` (or as an
   environment variable) — leave the corresponding `ANTHROPIC_API_KEY` / `OPENAI_API_KEY` /
   `GITHUB_TOKEN` lines blank.

`config.py` resolves each secret from the environment/`.env` first, and only falls back to Key
Vault (via `DefaultAzureCredential`, which picks up the managed identity automatically — no
`az login` needed on the instance itself) if the environment variable is unset. If
`azure-identity`/`azure-keyvault-secrets` aren't installed or the vault is unreachable, it logs a
warning and simply falls back to whatever's in the environment — this never crashes a scan.

### 5.3 Networking

If your workspace uses an **Azure ML managed virtual network** with outbound traffic restricted
to an allow-list (common in enterprise setups), CodeSentinel needs outbound HTTPS (443) to:

- `api.anthropic.com` and/or `api.openai.com` (whichever provider(s) you configured)
- `github.com` (or your git host) for cloning
- `<your-vault-name>.vault.azure.net` if you're using Key Vault (usually already allowed by default)

Ask your workspace admin to add FQDN outbound rules for these if `python main.py --check-keys`
(or the connectivity cell in the notebook) fails with a connection/timeout error rather than an
authentication error — that distinction tells you whether it's a network block or a bad key.

### 5.4 Interactive notebook

`notebooks/codesentinel_quickstart.ipynb` runs the pipeline directly from notebook cells (using
Jupyter's native top-level `await` — no `asyncio.run()` needed) and renders results inline: the
Markdown report, a `pandas` findings table, and a severity bar chart. This is the more
"JupyterLab-idiomatic" way to run and explore a scan; `python main.py --repo-url ...` from a
terminal cell (`!python main.py ...`) works too and is better suited to unattended/CI-style runs.

### 5.5 Where reports (and clones) should live

- **Reports**: point `OUTPUT_DIR` (in `.env`, or `settings.output_dir` in the notebook) at your
  workspace's persistent mounted storage — typically under `~/cloudfiles/code/Users/<you>/` —
  rather than local disk, so reports survive the compute instance being stopped/restarted or
  recreated. Local disk (the default `./reports`) persists across stop/start of the *same*
  instance but is not backed by the workspace's blob storage.
- **Clones**: the temporary git clone made during a scan always lands on local disk (fast, and
  it's deleted right after the scan) — this is intentional and doesn't need to change. If your
  instance's default temp location is low on space, set `CLONE_WORKDIR` in `.env` to a directory
  on a larger attached disk.

---

## 6. Configuration reference (`.env`)

| Variable | Default | Description |
|---|---|---|
| `ANTHROPIC_API_KEY` | — | Your Anthropic API key. |
| `OPENAI_API_KEY` | — | Your OpenAI API key. |
| `ANTHROPIC_MODEL` | `claude-sonnet-4-5-20250929` | Model ID. Check [docs.claude.com](https://docs.claude.com/en/docs/about-claude/models) for what's current on your account. |
| `OPENAI_MODEL` | `gpt-4o` | Model ID. Check the [OpenAI models docs](https://platform.openai.com/docs/models) for what's current. |
| `PRIMARY_LLM_PROVIDER` | `anthropic` | `anthropic` or `openai` — tried first; the other is the automatic fallback. |
| `GITHUB_TOKEN` | — | Only needed for private repos. Fine-grained PAT with read-only `Contents` scope. |
| `AZURE_KEY_VAULT_URL` | — | Optional. If set, blank secrets above are fetched from this Key Vault instead (see section 5.2). Requires `requirements-azure.txt`. |
| `CLONE_WORKDIR` | — | Optional. Base directory for the temporary per-scan clone; leave blank for the OS default temp location. |
| `MAX_FILE_SIZE_KB` | `400` | Files larger than this are skipped (keeps cost/time bounded). |
| `MAX_FILES` | `400` | Hard cap on number of files analyzed by the LLM per scan. |
| `CHUNK_CHAR_LIMIT` | `9000` | Files larger than this are split into multiple LLM calls, on line boundaries. |
| `LLM_CONCURRENCY` | `5` | Max concurrent in-flight LLM requests. Raise for speed (mind rate limits), lower if you're hitting 429s. |
| `LLM_MAX_TOKENS` | `3000` | Max output tokens per analysis call. |
| `LLM_TEMPERATURE` | `0.1` | Kept low deliberately — this is an analysis task, not a creative one. |
| `LLM_MAX_RETRIES` | `3` | Per-provider retry attempts (exponential backoff) before falling back to the other provider. |
| `ENABLE_SEMGREP` / `ENABLE_BANDIT` / `ENABLE_GITLEAKS` / `ENABLE_DEPENDENCY_AUDIT` | `true` | Toggle individual static tools. |
| `ENABLE_LLM_ANALYSIS` | `true` | Toggle the LLM semantic-review stage. |
| `ENABLE_JUDGE` | `true` | Toggle the LLM-as-judge validation stage. **Turning this off is not recommended** — the report will contain unvalidated, noisier findings. |
| `OUTPUT_DIR` | `./reports` | Where `scan_report.md` / `scan_report.json` are written. |
| `KEEP_CLONE` | `false` | Keep the temporary clone instead of deleting it after the scan. |
| `LOG_LEVEL` | `INFO` | Standard Python logging level. |

---

## 7. Usage

### Validate your setup first

```bash
python main.py --check-keys
```

This sends one minimal request to every configured provider and reports whether each one is reachable and authenticated — do this before your first real scan so you're not debugging API issues mid-run.

### Run a scan

```bash
python main.py --repo-url https://github.com/<org>/<repo>.git
```

Scan a specific branch, and write reports somewhere specific:

```bash
python main.py \
  --repo-url https://github.com/<org>/<repo>.git \
  --branch develop \
  --output-dir ./reports/my-repo
```

Scan a private repository (requires `GITHUB_TOKEN` in `.env`):

```bash
python main.py --repo-url https://github.com/<org>/<private-repo>.git
```

Other flags:

| Flag | Effect |
|---|---|
| `--skip-static` | Skip all static tools; LLM-only analysis for this run. |
| `--skip-judge` | Skip the LLM-as-judge pass (faster/cheaper, noisier report — not recommended). |
| `--keep-clone` | Don't delete the temporary clone after scanning (equivalent to `KEEP_CLONE=true`). |

### Try it on the bundled vulnerable sample app first

Before pointing this at a real repository, it's worth confirming end-to-end behavior against `tests/vulnerable_sample_app/`, which contains deliberate, known issues (SQL injection, command injection, hardcoded secrets, insecure deserialization, weak hashing, path traversal, and outdated dependencies with known CVEs):

```bash
python main.py --repo-url file://$(pwd)/tests/vulnerable_sample_app --output-dir ./reports/sample
```

(`git clone` supports local `file://` paths, so this exercises the exact same cloning/discovery/scanning code path as a real GitHub URL, at zero API-key risk for the "does this even run" check — the LLM stages still make real API calls.)

---

## 8. Reading the report

`reports/scan_report.md` is organized by severity (`CRITICAL` → `INFO`). Each finding shows:

- **Location** — file and line range
- **Source** — which tool/model produced it, and which model judged it
- **CWE / OWASP category** — for triage and compliance mapping
- **Confidence** — the analyzer's own confidence score (boosted when multiple sources corroborate the same issue)
- **Judge verdict** — ✅ `CONFIRMED`, ⚠️ `NEEDS_REVIEW`, or silently dropped if `REJECTED` (rejected findings are omitted from the Markdown report but retained in the JSON for auditability)
- **Recommended fix** — specific remediation guidance, with a corrected code snippet where applicable

`reports/scan_report.json` contains the same data in full (including rejected findings and judge rationale for every item) — use this for CI gating, dashboards, or feeding into a ticketing system.

**Read the "Judge verdict" carefully.** `NEEDS_REVIEW` means the automated judge itself was not confident and a human should look at it — treat it as a work queue, not as noise to ignore.

---

## 9. Extending CodeSentinel

**Add a third LLM provider** (e.g. a local model, Gemini, etc.): implement a new subclass of `BaseLLMClient` in `agents/llm_providers.py` (see `AnthropicClient` / `OpenAIClient` for the pattern), then add it to `build_router()`.

**Add a new static-analysis tool**: add a `run_<tool>(repo_path) -> list[Finding]` function to `scanners/static_scanners.py` following the existing pattern (check `shutil.which`, run via subprocess with a timeout, parse into `Finding` objects, fail soft), then wire it into `_run_static_scanners()` in `agents/orchestrator.py` and add an `ENABLE_<TOOL>` setting in `config.py`.

**Add SARIF output** (for GitHub code-scanning integration): add a `reporting/sarif_report.py` that maps `Finding` → SARIF `result` objects (CWE goes in `rule.properties`, severity maps to SARIF `level`), and call it from `agents/orchestrator.py` alongside the existing Markdown/JSON writers.

---

## 10. Running the test suite

```bash
pip install -r requirements.txt   # includes pytest
pytest -v
```

The included tests are pure-logic unit tests (JSON extraction from LLM output, finding deduplication, file discovery against the bundled sample app) — they don't call any LLM API and don't require API keys, so they're safe to run in CI without secrets.

---

## 11. Docker

```bash
docker build -t codesentinel .
docker run --rm \
  --env-file .env \
  -v "$(pwd)/reports:/app/reports" \
  codesentinel --repo-url https://github.com/<org>/<repo>.git
```

The image bundles Python, git, gitleaks, semgrep, bandit, and pip-audit. It does not include Node/npm — build a derived image with `apt-get install -y nodejs npm` if you need `npm audit` coverage for JS/TS repositories.

---

## 12. CI integration

See `ci/github-actions-security-scan.yml.example` for a ready-to-adapt GitHub Actions workflow that runs CodeSentinel on push and on a weekly schedule, and uploads the report as a build artifact. Add `ANTHROPIC_API_KEY` / `OPENAI_API_KEY` as repository secrets before enabling it.

---

## 13. Cost and performance tuning

LLM analysis cost scales with file count × chunk count, and the judge/recommendation stages add one call per finding. To control spend:

- Lower `MAX_FILES` / `MAX_FILE_SIZE_KB` to scope a scan to the parts of a repo you actually care about (or point `--repo-url` at a specific subdirectory checkout).
- Raise `CHUNK_CHAR_LIMIT` to send fewer, larger requests (trades off some per-file analysis depth against fewer round trips).
- `LLM_CONCURRENCY` controls wall-clock time, not cost — raise it (mind provider rate limits) to finish faster without spending more.
- `--skip-judge` roughly halves the LLM call count but is not recommended for anything you intend to act on — it removes the false-positive filter.

---

## 14. Limitations and responsible use

- **This is AI-assisted analysis, not a certification.** LLMs can still miss vulnerabilities, and — despite the independent judge pass specifically designed to catch this — can occasionally produce an incorrect verdict. Use this to *prioritize* human security review, not to replace it, especially before any compliance, audit, or release-gating decision.
- **Code leaves your machine.** File contents are sent to the Anthropic and/or OpenAI APIs for analysis. Do not scan repositories containing data you're not authorized to send to a third-party API, and check your organization's data-handling policies first.
- **Only scan repositories you're authorized to scan.** Running automated security tooling against code you don't own or have permission to test may violate terms of service or law, depending on the target and your relationship to it.
- **Secrets found by Gitleaks should be rotated, not just fixed in code** — if a real credential was committed, assume it's compromised and rotate it regardless of whether you also remove it from source and history.

---

## 15. Troubleshooting

| Symptom | Likely cause / fix |
|---|---|
| `No LLM provider configured` | Neither `ANTHROPIC_API_KEY` nor `OPENAI_API_KEY` is set in `.env` (and `.env` must be in the working directory you run `python main.py` from). |
| `git clone failed: ...` | Check the URL, branch name, and — for private repos — that `GITHUB_TOKEN` is set and has repo read access. |
| Static tool warnings ("not found on PATH") | Expected if you haven't installed that optional tool; the scan continues without it. Install it per section 4 if you want that coverage (or section 5 if you're on Azure ML). |
| Every finding is `NEEDS_REVIEW` with "judge could not be reached" | Both LLM providers are failing (check `--check-keys` output, and API status pages) — the judge fails safe to `NEEDS_REVIEW` rather than silently dropping findings. |
| Scan is slow | Lower `MAX_FILES`, raise `LLM_CONCURRENCY`, or use `--skip-judge` for a quick first pass (then a full run once you've scoped the target). |
| On Azure ML: connection/timeout errors (not auth errors) calling the LLM APIs | Your workspace's managed VNet is likely blocking outbound access. Ask your admin for FQDN outbound rules per section 5.3. |
| On Azure ML: `asyncio.run() cannot be called from a running event loop` | You pasted code from `main.py` into a notebook cell. Use `await run_scan(...)` directly instead (see `notebooks/codesentinel_quickstart.ipynb`), or `import nest_asyncio; nest_asyncio.apply()` first. |
| `pip-audit` / `npm audit` produce nothing | These only run when the corresponding manifest (`requirements.txt`, `package-lock.json`) exists in the repo, and require the tool to be installed. |

---

## License

MIT — see `LICENSE` (add your organization's preferred license text; none is bundled by default).
