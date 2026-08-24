"""One-off generator script for codesentinel_quickstart.ipynb. Not part of
the runtime pipeline -- run this only if you're editing the notebook's
structure; for content edits, just edit the .ipynb directly in JupyterLab."""
import nbformat as nbf

nb = nbf.v4.new_notebook()
cells = []

cells.append(nbf.v4.new_markdown_cell(
"""# CodeSentinel -- Azure ML Studio Quickstart

Interactive walkthrough for running CodeSentinel from an Azure ML compute instance's JupyterLab.
This notebook: installs dependencies, validates your LLM API keys, runs a scan against a target
GitHub repo, and renders the results inline (report, findings table, severity chart).

**Before running:** if you haven't already, run the one-time setup from a JupyterLab **Terminal**
(installs static-analysis tools + gitleaks + a dedicated kernel):

```bash
git clone <your-repo-url> codesentinel
cd codesentinel
bash setup_azureml.sh
```

Then select the **Python (codesentinel)** kernel for this notebook (top-right kernel picker).

**Network note:** if this workspace uses an Azure ML managed virtual network with outbound
traffic restricted to an allow-list (common in enterprise workspaces), you'll need outbound HTTPS
(port 443) allowed to `api.anthropic.com`, `api.openai.com`, and `github.com` / your git host --
ask your workspace admin to add FQDN outbound rules if the connectivity check below fails with a
connection error rather than an auth error. See README.md for details.
"""
))

cells.append(nbf.v4.new_code_cell(
"""# If you skipped setup_azureml.sh, uncomment to install dependencies from this cell instead:
# %pip install -q -r ../requirements.txt -r ../requirements-azure.txt

import sys, os

# Make the project importable regardless of whether Jupyter's working
# directory is the repo root or this notebooks/ folder.
PROJECT_ROOT = os.path.abspath("..") if os.path.basename(os.getcwd()) == "notebooks" else os.getcwd()
if PROJECT_ROOT not in sys.path:
    sys.path.insert(0, PROJECT_ROOT)
print("Project root:", PROJECT_ROOT)

# Safety net: top-level `await` works natively in modern Jupyter/ipykernel
# (what this notebook uses below), but nest_asyncio makes asyncio.run()
# work too, in case you copy code from main.py into a cell as-is.
try:
    import nest_asyncio
    nest_asyncio.apply()
except ImportError:
    pass  # fine -- only needed if you use asyncio.run() directly in a cell
"""
))

cells.append(nbf.v4.new_markdown_cell(
"""## 1. Configure

Two ways to provide your `ANTHROPIC_API_KEY` / `OPENAI_API_KEY` (configure at least one, both
recommended for fallback + independent judging):

- **`.env` file** (simplest): copy `.env.example` to `.env` in the repo root and fill it in.
- **Azure Key Vault** (recommended if this compute instance / notebook is shared): set
  `AZURE_KEY_VAULT_URL` below (or in `.env`) and store secrets named `anthropic-api-key`,
  `openai-api-key`, `github-token` in that vault. `config.py` will fetch them automatically via
  the compute instance's managed identity -- no key material needs to touch disk here.

Either way, keys are never printed by this notebook.
"""
))

cells.append(nbf.v4.new_code_cell(
"""# Uncomment and set this if you're using Azure Key Vault instead of / in addition to .env:
# os.environ["AZURE_KEY_VAULT_URL"] = "https://<your-vault-name>.vault.azure.net/"

from config import load_settings
from utils.logger import setup_logging

settings = load_settings()
setup_logging(settings.log_level)

problems = settings.validate()
for p in problems:
    print("NOTE:", p)

print("\\nConfigured providers (priority order):", settings.configured_providers())
"""
))

cells.append(nbf.v4.new_markdown_cell(
"""## 2. Validate connectivity

Sends one minimal request to every configured provider. A `401`/`AuthenticationError` means the
key is wrong; a connection/timeout error more likely means outbound network access to that
provider is blocked from this workspace (see the network note above).
"""
))

cells.append(nbf.v4.new_code_cell(
"""from main import check_keys

exit_code = await check_keys(settings)
print("\\nAll configured providers reachable:" , exit_code == 0)
"""
))

cells.append(nbf.v4.new_markdown_cell(
"""## 3. Run a scan

Set the target repository below. For a quick, zero-cost-risk dry run of the pipeline's plumbing
(cloning, file discovery) before spending API calls, try the bundled intentionally-vulnerable
sample app first: `REPO_URL = f"file://{PROJECT_ROOT}/tests/vulnerable_sample_app"`.

**On Azure ML:** point `OUTPUT_DIR` at your persistent workspace storage (the `~/cloudfiles/...`
mount) rather than local disk, so reports survive if this compute instance is ever recreated.
"""
))

cells.append(nbf.v4.new_code_cell(
"""REPO_URL = "https://github.com/<org>/<repo>.git"   # <-- set your target repo
BRANCH = None                                        # e.g. "main", or None for the default branch

# Optional: persist reports to Azure ML's mounted workspace storage instead of local disk.
# import glob
# candidates = glob.glob(os.path.expanduser("~/cloudfiles/code/Users/*"))
# if candidates:
#     settings.output_dir = os.path.join(candidates[0], "codesentinel-reports")

from agents.orchestrator import run_scan

report = await run_scan(REPO_URL, BRANCH, settings)

s = report.summary
print(f"Confirmed: {s.total_findings_confirmed} | Needs review: {s.total_findings_needs_review} "
      f"| Rejected: {s.total_findings_rejected} (of {s.total_findings_raw} raw findings)")
print("Reports written to:", settings.output_dir)
"""
))

cells.append(nbf.v4.new_markdown_cell("## 4. Read the report inline"))

cells.append(nbf.v4.new_code_cell(
"""from IPython.display import Markdown, display
import os

md_path = os.path.join(settings.output_dir, "scan_report.md")
with open(md_path) as f:
    display(Markdown(f.read()))
"""
))

cells.append(nbf.v4.new_markdown_cell("## 5. Findings as a table + severity chart"))

cells.append(nbf.v4.new_code_cell(
"""import pandas as pd
from models.schemas import JudgeVerdict, SEVERITY_RANK

reportable = [f for f in report.findings if f.judge_verdict != JudgeVerdict.REJECTED]
reportable.sort(key=lambda f: (SEVERITY_RANK[f.effective_severity], f.file_path, f.line_start or 0))

df = pd.DataFrame([{
    "severity": f.effective_severity.value,
    "file": f.file_path,
    "line": f.line_start,
    "title": f.title,
    "cwe": f.cwe,
    "source": f.source.value,
    "judge_verdict": f.judge_verdict.value if f.judge_verdict else None,
    "confidence": round(f.confidence, 2),
} for f in reportable])

df
"""
))

cells.append(nbf.v4.new_code_cell(
"""import matplotlib.pyplot as plt

order = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"]
counts = [report.summary.severity_breakdown.get(sev, 0) for sev in order]

fig, ax = plt.subplots(figsize=(6, 3.5))
ax.bar(order, counts, color=["#b91c1c", "#c2410c", "#a16207", "#1d4ed8", "#6b7280"])
ax.set_ylabel("Findings")
ax.set_title("CodeSentinel findings by severity")
for i, c in enumerate(counts):
    if c:
        ax.text(i, c, str(c), ha="center", va="bottom")
plt.show()
"""
))

cells.append(nbf.v4.new_markdown_cell(
"""## Next steps

- Adjust `MAX_FILES`, `CHUNK_CHAR_LIMIT`, `LLM_CONCURRENCY` in `.env` (or on `settings` directly
  before calling `run_scan`) to tune cost/speed for larger repos.
- `report.findings` (JSON-serializable Pydantic models) is available for further analysis --
  e.g. filter to `CRITICAL`/`HIGH` and post to a ticketing system.
- See `ci/github-actions-security-scan.yml.example` to run this automatically on every push,
  instead of (or in addition to) interactively from this notebook.
"""
))

nb["cells"] = cells
nb["metadata"] = {
    "kernelspec": {"display_name": "Python (codesentinel)", "language": "python", "name": "codesentinel"},
    "language_info": {"name": "python", "pygments_lexer": "ipython3"},
}

with open("codesentinel_quickstart.ipynb", "w") as f:
    nbf.write(nb, f)

print("wrote codesentinel_quickstart.ipynb")
