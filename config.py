"""
Central configuration. Everything secret or environment-specific is read
from environment variables (populated from a local .env file via
python-dotenv) -- nothing is hardcoded, and nothing is logged.

Optional Azure ML support: if a secret isn't found in the environment /
.env file, and AZURE_KEY_VAULT_URL is set, we fall back to reading it from
Azure Key Vault using DefaultAzureCredential. On an Azure ML compute
instance this "just works" via the instance's managed identity (or your
`az login` session), with no key material ever needing to live in a local
.env file -- the recommended setup when this notebook/repo is shared on a
workspace compute instance other people can also access. See README.md
section "Running in Azure ML Studio / JupyterLab" for setup.
"""
from __future__ import annotations

import logging
import os
from dataclasses import dataclass, field

from dotenv import load_dotenv

load_dotenv()  # loads .env from the current working directory if present

logger = logging.getLogger("codesentinel.config")

_keyvault_client = None
_keyvault_init_attempted = False


def _get_bool(name: str, default: bool) -> bool:
    val = os.getenv(name)
    if val is None:
        return default
    return val.strip().lower() in ("1", "true", "yes", "on")


def _get_int(name: str, default: int) -> int:
    val = os.getenv(name)
    try:
        return int(val) if val is not None else default
    except ValueError:
        return default


def _get_float(name: str, default: float) -> float:
    val = os.getenv(name)
    try:
        return float(val) if val is not None else default
    except ValueError:
        return default


def _keyvault_client_or_none():
    """Lazily build an Azure Key Vault SecretClient, once, using
    DefaultAzureCredential (which transparently picks up an Azure ML
    compute instance's managed identity, an `az login` session, or
    environment-based service principal credentials -- whichever is
    available). Returns None (and logs why, once) if AZURE_KEY_VAULT_URL
    isn't set or the azure-identity / azure-keyvault-secrets packages
    aren't installed, so this stays fully optional off of Azure."""
    global _keyvault_client, _keyvault_init_attempted
    if _keyvault_init_attempted:
        return _keyvault_client
    _keyvault_init_attempted = True

    vault_url = os.getenv("AZURE_KEY_VAULT_URL")
    if not vault_url:
        return None

    try:
        from azure.identity import DefaultAzureCredential
        from azure.keyvault.secrets import SecretClient

        credential = DefaultAzureCredential()
        _keyvault_client = SecretClient(vault_url=vault_url, credential=credential)
        logger.info("Azure Key Vault configured as secret fallback: %s", vault_url)
    except ImportError:
        logger.warning(
            "AZURE_KEY_VAULT_URL is set but azure-identity/azure-keyvault-secrets aren't installed. "
            "Run: pip install -r requirements-azure.txt. Falling back to environment variables only."
        )
        _keyvault_client = None
    except Exception as exc:  # noqa: BLE001 - auth/network issues shouldn't crash config loading
        logger.warning("Could not initialize Azure Key Vault client (%s). Falling back to environment variables.", exc)
        _keyvault_client = None

    return _keyvault_client


def _get_secret(env_name: str, keyvault_secret_name: str | None = None) -> str | None:
    """Resolve a secret: environment variable / .env first (fast path,
    works everywhere), then Azure Key Vault if configured. Never logs the
    value itself."""
    val = os.getenv(env_name)
    if val:
        return val

    client = _keyvault_client_or_none()
    if client is None:
        return None

    secret_name = keyvault_secret_name or env_name.replace("_", "-").lower()
    try:
        return client.get_secret(secret_name).value
    except Exception as exc:  # noqa: BLE001 - e.g. secret not found, no permission
        logger.warning("Could not fetch secret '%s' from Azure Key Vault: %s", secret_name, exc)
        return None


@dataclass
class Settings:
    # --- LLM provider credentials & models ---
    # Resolved from env/.env first, then Azure Key Vault (if AZURE_KEY_VAULT_URL
    # is set) -- see _get_secret() above.
    anthropic_api_key: str | None = field(default_factory=lambda: _get_secret("ANTHROPIC_API_KEY"))
    openai_api_key: str | None = field(default_factory=lambda: _get_secret("OPENAI_API_KEY"))

    anthropic_model: str = field(default_factory=lambda: os.getenv("ANTHROPIC_MODEL", "claude-sonnet-4-5-20250929"))
    openai_model: str = field(default_factory=lambda: os.getenv("OPENAI_MODEL", "gpt-4o"))

    # Which provider is tried first for analysis / recommendations.
    # The *other* configured provider is used automatically as a fallback,
    # and preferentially as the independent judge.
    primary_provider: str = field(default_factory=lambda: os.getenv("PRIMARY_LLM_PROVIDER", "anthropic").lower())

    # --- GitHub ---
    github_token: str | None = field(default_factory=lambda: _get_secret("GITHUB_TOKEN"))

    # --- Scan behaviour ---
    # Where the temporary shallow clone is created. On an Azure ML compute
    # instance this defaults to the local OS disk (via tempfile, unaffected
    # by this setting if left unset) which is fine since the clone is
    # deleted after each scan -- override only if you've hit disk-space
    # limits on the instance's default temp location.
    clone_workdir: str | None = field(default_factory=lambda: os.getenv("CLONE_WORKDIR") or None)
    max_file_size_kb: int = field(default_factory=lambda: _get_int("MAX_FILE_SIZE_KB", 400))
    max_files: int = field(default_factory=lambda: _get_int("MAX_FILES", 400))
    chunk_char_limit: int = field(default_factory=lambda: _get_int("CHUNK_CHAR_LIMIT", 9000))
    llm_concurrency: int = field(default_factory=lambda: _get_int("LLM_CONCURRENCY", 5))
    llm_max_tokens: int = field(default_factory=lambda: _get_int("LLM_MAX_TOKENS", 3000))
    llm_temperature: float = field(default_factory=lambda: _get_float("LLM_TEMPERATURE", 0.1))
    llm_max_retries: int = field(default_factory=lambda: _get_int("LLM_MAX_RETRIES", 3))

    enable_semgrep: bool = field(default_factory=lambda: _get_bool("ENABLE_SEMGREP", True))
    enable_bandit: bool = field(default_factory=lambda: _get_bool("ENABLE_BANDIT", True))
    enable_gitleaks: bool = field(default_factory=lambda: _get_bool("ENABLE_GITLEAKS", True))
    enable_dependency_audit: bool = field(default_factory=lambda: _get_bool("ENABLE_DEPENDENCY_AUDIT", True))
    enable_llm_analysis: bool = field(default_factory=lambda: _get_bool("ENABLE_LLM_ANALYSIS", True))
    enable_judge: bool = field(default_factory=lambda: _get_bool("ENABLE_JUDGE", True))

    output_dir: str = field(default_factory=lambda: os.getenv("OUTPUT_DIR", "./reports"))
    keep_clone: bool = field(default_factory=lambda: _get_bool("KEEP_CLONE", False))
    log_level: str = field(default_factory=lambda: os.getenv("LOG_LEVEL", "INFO"))

    def configured_providers(self) -> list[str]:
        providers = []
        # primary first, if configured
        order = [self.primary_provider, "openai" if self.primary_provider != "openai" else "anthropic"]
        for p in order:
            if p == "anthropic" and self.anthropic_api_key and "anthropic" not in providers:
                providers.append("anthropic")
            if p == "openai" and self.openai_api_key and "openai" not in providers:
                providers.append("openai")
        return providers

    def validate(self) -> list[str]:
        problems = []
        if not self.anthropic_api_key and not self.openai_api_key:
            problems.append(
                "No LLM API keys configured. Set ANTHROPIC_API_KEY and/or OPENAI_API_KEY in your .env file."
            )
        if not self.anthropic_api_key or not self.openai_api_key:
            problems.append(
                "Only one LLM provider is configured. CodeSentinel will still run, but automatic "
                "provider fallback and independent LLM-as-judge cross-validation will be disabled. "
                "For the full 'industry standard' setup, configure both ANTHROPIC_API_KEY and OPENAI_API_KEY."
            )
        return problems


def load_settings() -> Settings:
    return Settings()
