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

ISSUER_URL = f"http://192.168.31.213:{ISSUER_PORT}"
RSU_URL = f"http://192.168.31.213:{RSU_PORT}"
TA_URL = f"http://192.168.31.213:{TA_PORT}"


ISSUER_SHARED_SECRET = os.getenv("ISSUER_SHARED_SECRET", "replace-this-issuer-secret")
RSU_SHARED_SECRET = os.getenv("RSU_SHARED_SECRET", "replace-this-rsu-secret")
TRACE_FERNET_KEY = "aPDwdRtdfj7us2UEQoEFC0JUns49Rrup3aemkDgPCmE="

DEFAULT_DOMAIN = os.getenv("DEFAULT_DOMAIN", "RSU-DOMAIN-001")
DEFAULT_REVOCATION_VERSION = int(os.getenv("DEFAULT_REVOCATION_VERSION", "1"))
DEFAULT_AUTH_CYCLE = int(os.getenv("DEFAULT_AUTH_CYCLE", "1"))
TOKEN_TTL_SECONDS = int(os.getenv("TOKEN_TTL_SECONDS", "300"))
NONCE_TTL_SECONDS = int(os.getenv("NONCE_TTL_SECONDS", "30"))
HTTP_TIMEOUT = float(os.getenv("HTTP_TIMEOUT", "20"))
TPM_MODE = os.getenv("TPM_MODE", "auto").lower()
TPM2TOOLS_TCTI = os.getenv("TPM2TOOLS_TCTI", "")

RSU_EVENT_LOG_MODE = os.getenv("RSU_EVENT_LOG_MODE", "async").lower()
RSU_EVENT_LOG_QUEUE_MAX = int(os.getenv("RSU_EVENT_LOG_QUEUE_MAX", "20000"))
RSU_EVENT_LOG_BATCH_SIZE = int(os.getenv("RSU_EVENT_LOG_BATCH_SIZE", "64"))
RSU_EVENT_LOG_FLUSH_INTERVAL_MS = int(os.getenv("RSU_EVENT_LOG_FLUSH_INTERVAL_MS", "40"))
RSU_NONCE_CLEANUP_INTERVAL_SECONDS = float(os.getenv("RSU_NONCE_CLEANUP_INTERVAL_SECONDS", "2.0"))

RSU_SERVER_MODE = os.getenv("RSU_SERVER_MODE", "flask").lower()
RSU_WAITRESS_THREADS = int(os.getenv("RSU_WAITRESS_THREADS", "16"))
RSU_WAITRESS_CONNECTION_LIMIT = int(os.getenv("RSU_WAITRESS_CONNECTION_LIMIT", "2048"))

DATA_DIR.mkdir(parents=True, exist_ok=True)
LOG_DIR.mkdir(parents=True, exist_ok=True)
