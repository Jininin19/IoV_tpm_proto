from __future__ import annotations

import base64
import hashlib
import os
import shutil
import subprocess
import tempfile
from pathlib import Path

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec

from config import DATA_DIR, TPM_MODE, TPM2TOOLS_TCTI


class TPMError(RuntimeError):
    pass


class TPMManager:
    def __init__(self, vehicle_id: str):
        self.vehicle_id = vehicle_id
        self.base = Path(DATA_DIR) / "vehicle" / vehicle_id / "tpm"
        self.base.mkdir(parents=True, exist_ok=True)
        self.primary_ctx = self.base / "primary.ctx"
        self.key_pub = self.base / "vehicle.pub"
        self.key_priv = self.base / "vehicle.priv"
        self.key_ctx = self.base / "vehicle.ctx"
        self.pub_pem = self.base / "vehicle_pub.pem"
        self.soft_priv_pem = self.base / "vehicle_soft_priv.pem"
        self.mode_file = self.base / "tpm_mode.txt"
        self.runtime_mode = "unknown"
        self.primary_handle = self._persistent_handle(0x81010000)
        self.signing_handle = self._persistent_handle(0x81020000)

    def _persistent_handle(self, base_handle: int) -> str:
        suffix = int(hashlib.sha256(self.vehicle_id.encode("utf-8")).hexdigest()[:4], 16)
        return hex(base_handle + (suffix % 0x1000))

    def _env(self) -> dict[str, str]:
        env = os.environ.copy()
        if TPM2TOOLS_TCTI:
            env["TPM2TOOLS_TCTI"] = TPM2TOOLS_TCTI
        return env

    def _run(self, *args: str, allow_fail: bool = False) -> subprocess.CompletedProcess[str]:
        if shutil.which(args[0]) is None:
            raise TPMError(f"TPM command not found: {args[0]}. Install tpm2-tools and swtpm, or use TPM_MODE=software.")
        proc = subprocess.run(args, capture_output=True, text=True, check=False, env=self._env())
        if proc.returncode != 0 and not allow_fail:
            extra_hint = ""
            stderr = proc.stderr or ""
            if "No standard TCTI could be loaded" in stderr or "Could not load tcti" in stderr:
                extra_hint = (
                    "\nDiagnostics:" \
                    "\n1. Ensure the swtpm simulator is running." \
                    "\n2. Export TPM2TOOLS_TCTI=swtpm:host=127.0.0.1,port=2321." \
                    "\n3. Run tpm2_getcap properties-fixed to verify connectivity."
                )
            raise TPMError(
                f"Command failed: {' '.join(args)}\nSTDOUT: {proc.stdout}\nSTDERR: {stderr}{extra_hint}"
            )
        return proc

    def _handle_exists(self, handle: str) -> bool:
        proc = self._run("tpm2_readpublic", "-c", handle, allow_fail=True)
        return proc.returncode == 0

    def _flush_transients(self) -> None:
        proc = self._run("tpm2_getcap", "handles-transient", allow_fail=True)
        if proc.returncode != 0:
            return
        for line in proc.stdout.splitlines():
            handle = line.strip()
            if handle.startswith("- "):
                handle = handle[2:].strip()
            if handle.startswith("0x"):
                self._run("tpm2_flushcontext", handle, allow_fail=True)

    def _evict_handle(self, handle: str) -> None:
        if self._handle_exists(handle):
            self._run("tpm2_evictcontrol", "-C", "o", "-c", handle, handle, allow_fail=True)

    def _persist_transient(self, transient_ctx: Path, persistent_handle: str) -> None:
        self._evict_handle(persistent_handle)
        self._run("tpm2_evictcontrol", "-C", "o", "-c", str(transient_ctx), persistent_handle)

    def _cleanup_ctx_files(self) -> None:
        for path in (self.primary_ctx, self.key_ctx):
            if path.exists():
                path.unlink()

    def _ensure_persistent_primary(self) -> None:
        if self._handle_exists(self.primary_handle):
            return
        self._flush_transients()
        self._cleanup_ctx_files()
        self._run("tpm2_createprimary", "-C", "o", "-G", "ecc256", "-c", str(self.primary_ctx))
        self._persist_transient(self.primary_ctx, self.primary_handle)
        self._run("tpm2_flushcontext", str(self.primary_ctx), allow_fail=True)
        self._cleanup_ctx_files()

    def _ensure_persistent_signing_key(self) -> None:
        if self._handle_exists(self.signing_handle) and self.pub_pem.exists():
            return
        self._ensure_persistent_primary()
        self._flush_transients()
        self._cleanup_ctx_files()
        if self.key_pub.exists():
            self.key_pub.unlink()
        if self.key_priv.exists():
            self.key_priv.unlink()
        self._run(
            "tpm2_create",
            "-C",
            self.primary_handle,
            "-G",
            "ecc256:ecdsa-sha256",
            "-u",
            str(self.key_pub),
            "-r",
            str(self.key_priv),
        )
        self._run(
            "tpm2_load",
            "-C",
            self.primary_handle,
            "-u",
            str(self.key_pub),
            "-r",
            str(self.key_priv),
            "-c",
            str(self.key_ctx),
        )
        self._persist_transient(self.key_ctx, self.signing_handle)
        self._run("tpm2_flushcontext", str(self.key_ctx), allow_fail=True)
        self._cleanup_ctx_files()
        self._run("tpm2_readpublic", "-c", self.signing_handle, "-f", "pem", "-o", str(self.pub_pem))

    def _initialize_tools_mode(self) -> None:
        self._ensure_persistent_primary()
        self._ensure_persistent_signing_key()
        if not self.pub_pem.exists():
            self._run("tpm2_readpublic", "-c", self.signing_handle, "-f", "pem", "-o", str(self.pub_pem))
        self.runtime_mode = "tpm2-tools"
        self.mode_file.write_text(self.runtime_mode, encoding="utf-8")

    def _initialize_software_mode(self) -> None:
        if self.soft_priv_pem.exists() and self.pub_pem.exists():
            self.runtime_mode = "software"
            self.mode_file.write_text(self.runtime_mode, encoding="utf-8")
            return
        private_key = ec.generate_private_key(ec.SECP256R1())
        public_key = private_key.public_key()
        self.soft_priv_pem.write_bytes(
            private_key.private_bytes(
                encoding=serialization.Encoding.PEM,
                format=serialization.PrivateFormat.PKCS8,
                encryption_algorithm=serialization.NoEncryption(),
            )
        )
        self.pub_pem.write_bytes(
            public_key.public_bytes(
                encoding=serialization.Encoding.PEM,
                format=serialization.PublicFormat.SubjectPublicKeyInfo,
            )
        )
        self.runtime_mode = "software"
        self.mode_file.write_text(self.runtime_mode, encoding="utf-8")

    def initialize(self) -> None:
        preferred_mode = TPM_MODE
        if preferred_mode == "software":
            self._initialize_software_mode()
            return
        if preferred_mode == "tpm2":
            self._initialize_tools_mode()
            return
        if preferred_mode == "auto":
            try:
                self._initialize_tools_mode()
            except TPMError:
                self._initialize_software_mode()
            return
        try:
            self._initialize_tools_mode()
        except TPMError:
            self._initialize_software_mode()

    def public_pem(self) -> str:
        self.initialize()
        return self.pub_pem.read_text(encoding="utf-8")

    def sign(self, message: bytes) -> str:
        self.initialize()
        if self.runtime_mode == "software":
            private_key = serialization.load_pem_private_key(
                self.soft_priv_pem.read_bytes(),
                password=None,
            )
            signature = private_key.sign(message, ec.ECDSA(hashes.SHA256()))
            return base64.b64encode(signature).decode("utf-8")

        with tempfile.TemporaryDirectory() as tmpdir:
            msg_path = Path(tmpdir) / "msg.bin"
            sig_path = Path(tmpdir) / "sig.bin"
            msg_path.write_bytes(message)
            self._run(
                "tpm2_sign",
                "-c",
                self.signing_handle,
                "-g",
                "sha256",
                "-o",
                str(sig_path),
                "-f",
                "plain",
                str(msg_path),
            )
            return base64.b64encode(sig_path.read_bytes()).decode("utf-8")

    def describe_mode(self) -> str:
        self.initialize()
        return self.runtime_mode
