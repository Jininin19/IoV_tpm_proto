import os
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent
DATA_DIR = Path(os.getenv("IOV_DATA_DIR", BASE_DIR / "data"))
LOG_DIR = Path(os.getenv("IOV_LOG_DIR", BASE_DIR / "logs"))

ISSUER_HOST = os.getenv("ISSUER_HOST", "0.0.0.0")
ISSUER_PORT = int(os.getenv("ISSUER_PORT", "5001"))
RSU_HOST = os.getenv("RSU_HOST", "0.0.0.0")
RSU_PORT = int(os.getenv("RSU_PORT", "5002"))
TA_HOST = os.getenv("TA_HOST", "0.0.0.0")
TA_PORT = int(os.getenv("TA_PORT", "5003"))

ISSUER_URL = os.getenv("ISSUER_URL", f"http://127.0.0.1:{ISSUER_PORT}")
RSU_URL = os.getenv("RSU_URL", f"http://127.0.0.1:{RSU_PORT}")
TA_URL = os.getenv("TA_URL", f"http://127.0.0.1:{TA_PORT}")

ISSUER_SHARED_SECRET = os.getenv("ISSUER_SHARED_SECRET", "replace-this-issuer-secret")
RSU_SHARED_SECRET = os.getenv("RSU_SHARED_SECRET", "replace-this-rsu-secret")
TRACE_FERNET_KEY = "aPDwdRtdfj7us2UEQoEFC0JUns49Rrup3aemkDgPCmE="

DEFAULT_DOMAIN = os.getenv("DEFAULT_DOMAIN", "RSU-DOMAIN-001")
DEFAULT_REVOCATION_VERSION = int(os.getenv("DEFAULT_REVOCATION_VERSION", "1"))
DEFAULT_AUTH_CYCLE = int(os.getenv("DEFAULT_AUTH_CYCLE", "1"))
TOKEN_TTL_SECONDS = int(os.getenv("TOKEN_TTL_SECONDS", "300"))
NONCE_TTL_SECONDS = int(os.getenv("NONCE_TTL_SECONDS", "30"))
HTTP_TIMEOUT = float(os.getenv("HTTP_TIMEOUT", "10"))
TPM_MODE = os.getenv("TPM_MODE", "auto").lower()
TPM2TOOLS_TCTI = os.getenv("TPM2TOOLS_TCTI", "")

DATA_DIR.mkdir(parents=True, exist_ok=True)
LOG_DIR.mkdir(parents=True, exist_ok=True)

