"""
xeltis_secrets.py — Centralised credential resolver for XELTIS / NOVA7
=======================================================================
Priority order:
  1. Google Secret Manager (production)
  2. Environment variable fallback (local dev / CI)

Never logs or surfaces secret values. Call get_secret() wherever credentials
are needed; the rest of the codebase stays unaware of the storage backend.
"""

from __future__ import annotations

import json
import logging
import os
from functools import lru_cache
from typing import Optional

logger = logging.getLogger("XELTIS_SECRETS")

_GCP_PROJECT = os.getenv("GOOGLE_CLOUD_PROJECT", "white-setting-405903")

# Map: application env-var name → Secret Manager secret name
_SECRET_MAP: dict[str, str] = {
    "EE_CREDENTIALS":               "ee-credentials",
    "SUPABASE_ANON_KEY":            "supabase-anon-key",
    "SUPABASE_SERVICE_ROLE_KEY":    "supabase-service-role-key",
    "DB_PASS":                      "db-pass",
    "GEMINI_API_KEY":               "gemini-api-key",
    "GROQ_API_KEY":                 "groq-api-key",
    "GROK_API_KEY_2":               "grok-api-key-2",
    "GROK_API_KEY_MINERAL":         "grok-api-key-mineral",
    "Google_Custom_Search_API_Key": "google-custom-search-api-key",
    "ZOOM_CLIENT_SEC":              "zoom-client-sec",
    "ZOOM_HOOK_SECRET":             "zoom-hook-secret",
    "PINECONE_API_KEY":             "pinecone-api-key",
    "VITE_ALCHEMY_RPC":             "vite-alchemy-rpc",
    "VITE_IFB_API_KEY":             "vite-ifb-api-key",
    "CORE_API_KEY":                 "core-api-key",
    "OPENALEX_API_KEY":             "openalex-api-key",
}

_sm_client = None
_sm_available = False

def _get_sm_client():
    global _sm_client, _sm_available
    if _sm_client is not None:
        return _sm_client
    try:
        from google.cloud import secretmanager
        _sm_client = secretmanager.SecretManagerServiceClient()
        _sm_available = True
        logger.info("Secret Manager client initialised")
    except Exception as e:
        logger.warning(f"Secret Manager unavailable — falling back to env vars: {e}")
        _sm_client = None
        _sm_available = False
    return _sm_client


@lru_cache(maxsize=64)
def get_secret(env_var_name: str, default: Optional[str] = None) -> Optional[str]:
    """
    Retrieve a secret value. Tries Secret Manager first, then env var.
    Result is cached for the process lifetime (secrets don't change mid-run).
    Never logs the returned value.
    """
    sm_name = _SECRET_MAP.get(env_var_name)
    client = _get_sm_client()

    if client and sm_name:
        try:
            resource = f"projects/{_GCP_PROJECT}/secrets/{sm_name}/versions/latest"
            resp = client.access_secret_version(request={"name": resource})
            value = resp.payload.data.decode("UTF-8")
            logger.debug(f"Secret Manager: resolved {env_var_name} ✓")
            return value
        except Exception as e:
            logger.warning(f"SM fetch failed for {env_var_name}: {e} — trying env var")

    # Fallback to environment variable
    value = os.getenv(env_var_name, default)
    if value:
        logger.debug(f"Env var fallback: {env_var_name} ✓")
    else:
        logger.warning(f"Secret not found in SM or env: {env_var_name}")
    return value


def get_ee_credentials() -> dict:
    """Return Earth Engine credentials as a dict. Raises if unavailable."""
    raw = get_secret("EE_CREDENTIALS")
    if not raw:
        raise EnvironmentError(
            "EE_CREDENTIALS not found in Secret Manager or environment. "
            "Ensure the ee-credentials secret exists in project white-setting-405903."
        )
    return json.loads(raw)


def initialize_ee() -> bool:
    """
    Initialize Google Earth Engine using Secret Manager credentials.
    Returns True on success, False if EE is unavailable.
    """
    try:
        import ee
        import google.oauth2.service_account as sa

        creds_dict = get_ee_credentials()
        creds = sa.Credentials.from_service_account_info(
            creds_dict,
            scopes=[
                "https://www.googleapis.com/auth/earthengine",
                "https://www.googleapis.com/auth/cloud-platform",
            ],
        )
        ee.Initialize(creds)
        logger.info("Earth Engine initialised via Secret Manager ✓")
        return True
    except Exception as e:
        logger.error(f"Earth Engine initialisation failed: {e}")
        return False


def list_secrets() -> list[str]:
    """Return names of secrets configured in Secret Manager (for health checks)."""
    client = _get_sm_client()
    if not client:
        return []
    try:
        parent = f"projects/{_GCP_PROJECT}"
        secrets = [s.name.split("/")[-1] for s in client.list_secrets(request={"parent": parent})]
        return secrets
    except Exception as e:
        logger.warning(f"Cannot list secrets: {e}")
        return []
