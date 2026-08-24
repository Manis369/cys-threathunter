#!/usr/bin/env bash
# One-time setup for running CodeSentinel on an Azure ML compute instance /
# Azure ML Studio JupyterLab. Run this from a Terminal tab in JupyterLab
# (or a %%bash cell in a notebook) after cloning the repo:
#
#   git clone <your-repo-url> codesentinel
#   cd codesentinel
#   bash setup_azureml.sh
#
# What it does:
#   1. Creates an ISOLATED virtual environment at ./.venv and installs
#      CodeSentinel's dependencies into it -- deliberately NOT into the
#      compute instance's shared azureml_py3xx conda environment, which
#      Studio and other notebooks on the instance also depend on. Pinning
#      our deps (pydantic, etc.) into that shared environment risks
#      breaking things unrelated to this project.
#   2. Installs the gitleaks binary (not a pip package) for secret scanning.
#   3. Registers ./.venv as a selectable Jupyter kernel ("Python
#      (codesentinel)"), so notebooks/codesentinel_quickstart.ipynb can use
#      it without you manually activating anything.
#   4. Prints next steps.
#
# Safe to re-run (re-running reuses the existing ./.venv and reinstalls
# dependencies into it).
set -euo pipefail

VENV_DIR=".venv"

echo "== [1/5] Creating isolated virtual environment at ./${VENV_DIR} =="
if [ -d "$VENV_DIR" ]; then
  echo "./${VENV_DIR} already exists -- reusing it."
else
  python3 -m venv "$VENV_DIR"
fi
# shellcheck disable=SC1091
source "${VENV_DIR}/bin/activate"
echo "Using interpreter: $(which python) ($(python --version))"

echo "== [2/5] Installing Python dependencies into ${VENV_DIR} =="
pip install --quiet --upgrade pip
pip install --quiet -r requirements.txt -r requirements-azure.txt
echo "Done."

echo "== [3/5] Installing gitleaks (secret scanner) =="
if command -v gitleaks >/dev/null 2>&1; then
  echo "gitleaks already installed: $(gitleaks version)"
else
  GITLEAKS_VERSION="8.21.2"
  ARCH="$(uname -m)"
  case "$ARCH" in
    x86_64) GL_ARCH="x64" ;;
    aarch64|arm64) GL_ARCH="arm64" ;;
    *) echo "Unrecognized arch '$ARCH' -- skipping gitleaks install, install it manually if needed."; GL_ARCH="" ;;
  esac
  if [ -n "$GL_ARCH" ]; then
    TMP_TGZ="$(mktemp)"
    curl -sSL "https://github.com/gitleaks/gitleaks/releases/download/v${GITLEAKS_VERSION}/gitleaks_${GITLEAKS_VERSION}_linux_${GL_ARCH}.tar.gz" -o "$TMP_TGZ"
    INSTALL_DIR="${HOME}/.local/bin"
    mkdir -p "$INSTALL_DIR"
    tar -xzf "$TMP_TGZ" -C "$INSTALL_DIR" gitleaks
    rm -f "$TMP_TGZ"
    chmod +x "$INSTALL_DIR/gitleaks"
    echo "Installed gitleaks to $INSTALL_DIR/gitleaks"
    echo "Add this to your shell profile if $INSTALL_DIR isn't already on PATH:"
    echo "  export PATH=\"$INSTALL_DIR:\$PATH\""
    export PATH="$INSTALL_DIR:$PATH"
    gitleaks version || true
  fi
fi

echo "== [4/5] Registering Jupyter kernel for ${VENV_DIR} =="
# ipykernel is installed via requirements-azure.txt, into the venv itself,
# so this registers a kernel that actually points at the isolated
# interpreter -- not whatever environment happened to be active before.
python -m ipykernel install --user --name codesentinel --display-name "Python (codesentinel)"

deactivate

echo "== [5/5] Setup complete =="
echo ""
echo "Next steps:"
echo "  1. Copy .env.example to .env and fill in your API keys, OR configure"
echo "     AZURE_KEY_VAULT_URL to pull them from Azure Key Vault instead"
echo "     (see README.md > 'Running in Azure ML Studio / JupyterLab')."
echo "  2. From a terminal, activate the venv before running the CLI directly:"
echo "       source .venv/bin/activate"
echo "       python main.py --check-keys"
echo "  3. In JupyterLab, open notebooks/codesentinel_quickstart.ipynb and"
echo "     select the 'Python (codesentinel)' kernel (top-right kernel picker) --"
echo "     it already points at ./.venv, no activation needed inside the notebook."
