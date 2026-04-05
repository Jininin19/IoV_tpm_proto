from __future__ import annotations

import base64
import hashlib
import hmac
import json
import secrets
import time
from typing import Any

from config import DEFAULT_DOMAIN, TOKEN_TTL_SECONDS

# This prototype keeps the project in pure Python, but the strong-auth path now
# follows a pairing-style algebra model so it is structurally closer to the
# thesis design than the earlier scalar-only prototype.
Q = 2**255 - 19
ISSUER_SECRET = int(
    "1b2ef0de5f9130bd57ebf38705ef3c40f8e6cf514b2b83d3fe56cb61365f0d11",
    16,
) % Q
TA_SECRET = int(
    "2b9dc5fb0bb2ef3cacf1c8fd31f2be52af57fce8bf70eb5eb9c7631b72ae4e91",
    16,
) % Q
RSU_TOKEN_KEY = hashlib.sha256(b"iov-tpm-proto-rsu-token-key-v1").digest()

SYSTEM_PARAMS = {
    "q": Q,
    "h1": int("17da9f93067f1f90e1e8f8ca4dba942a", 16) % Q,
    "h2": int("2af4e28e2412a7a893d4118e318ce33f", 16) % Q,
    "h3": int("0f615d4ef890438db6ccdecf4d12a8b9", 16) % Q,
    "issuer_pk": ISSUER_SECRET,
    "ta_pk": TA_SECRET,
}
PAIRING_GT_GENERATOR = 5
PAIRING_GT_MODULUS = (1 << 2048) - 159


def canonical_json(obj: Any) -> bytes:
    return json.dumps(obj, ensure_ascii=False, separators=(",", ":"), sort_keys=True).encode("utf-8")


def mod_q(x: int) -> int:
    return x % Q


def rand_scalar() -> int:
    return secrets.randbelow(Q - 1) + 1


def inv_mod_q(x: int) -> int:
    return pow(mod_q(x), Q - 2, Q)


def hash_to_scalar(*parts: Any) -> int:
    h = hashlib.sha256()
    for part in parts:
        if isinstance(part, bytes):
            h.update(part)
        elif isinstance(part, str):
            h.update(part.encode("utf-8"))
        else:
            h.update(canonical_json(part))
    return int.from_bytes(h.digest(), "big") % Q


def sha256_hex(*parts: Any) -> str:
    h = hashlib.sha256()
    for part in parts:
        if isinstance(part, bytes):
            h.update(part)
        elif isinstance(part, str):
            h.update(part.encode("utf-8"))
        else:
            h.update(canonical_json(part))
    return h.hexdigest()


def build_device_binding(tpm_pub_pem: str) -> int:
    return hash_to_scalar("device-binding", tpm_pub_pem)


def verify_rsa_signature(public_pem: str, message: bytes, signature_b64: str) -> bool:
    try:
        from cryptography.exceptions import InvalidSignature
        from cryptography.hazmat.primitives import hashes
        from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa, utils
        from cryptography.hazmat.primitives.serialization import load_pem_public_key

        public_key = load_pem_public_key(public_pem.encode("utf-8"))
        signature = base64.b64decode(signature_b64)

        if isinstance(public_key, rsa.RSAPublicKey):
            public_key.verify(signature, message, padding.PKCS1v15(), hashes.SHA256())
            return True

        if isinstance(public_key, ec.EllipticCurvePublicKey):
            try:
                public_key.verify(signature, message, ec.ECDSA(hashes.SHA256()))
                return True
            except InvalidSignature:
                curve_bytes = (public_key.curve.key_size + 7) // 8
                expected_len = curve_bytes * 2
                if len(signature) != expected_len:
                    return False
                r_value = int.from_bytes(signature[:curve_bytes], "big")
                s_value = int.from_bytes(signature[curve_bytes:], "big")
                der_signature = utils.encode_dss_signature(r_value, s_value)
                public_key.verify(der_signature, message, ec.ECDSA(hashes.SHA256()))
                return True

        return False
    except (ImportError, ValueError, TypeError, InvalidSignature):
        return False


def g1_element(exp: int) -> dict[str, int]:
    return {"group": "G1", "exp": mod_q(exp)}


def g2_element(exp: int) -> dict[str, int]:
    return {"group": "G2", "exp": mod_q(exp)}


def _parse_group_element(value: Any, expected_group: str) -> dict[str, int]:
    if not isinstance(value, dict):
        raise ValueError("invalid group element")
    if value.get("group") != expected_group:
        raise ValueError("unexpected group element type")
    return {"group": expected_group, "exp": mod_q(int(value["exp"]))}


def pairing_apply(left: dict[str, int], right: dict[str, int]) -> int:
    g1 = _parse_group_element(left, "G1")
    g2 = _parse_group_element(right, "G2")
    exponent = mod_q(g1["exp"] * g2["exp"])
    return pow(PAIRING_GT_GENERATOR, exponent, PAIRING_GT_MODULUS)


def build_member_commitment(f_secret: int, k_secret: int, blind_r: int, device_binding: int) -> int:
    return mod_q(
        f_secret
        + SYSTEM_PARAMS["h1"] * k_secret
        + SYSTEM_PARAMS["h2"] * blind_r
        + SYSTEM_PARAMS["h3"] * device_binding
    )


def build_member_public_key(f_secret: int) -> dict[str, int]:
    return g1_element(f_secret)


def prove_member_commitment(
    commitment: int,
    f_secret: int,
    k_secret: int,
    blind_r: int,
    device_binding: int,
) -> dict[str, int]:
    wf = rand_scalar()
    wk = rand_scalar()
    wr = rand_scalar()
    witness = mod_q(wf + SYSTEM_PARAMS["h1"] * wk + SYSTEM_PARAMS["h2"] * wr)
    challenge = hash_to_scalar("register-proof", commitment, device_binding, witness)
    return {
        "witness": witness,
        "challenge": challenge,
        "zf": mod_q(wf + challenge * f_secret),
        "zk": mod_q(wk + challenge * k_secret),
        "zr": mod_q(wr + challenge * blind_r),
    }


def verify_member_commitment_proof(commitment: int, device_binding: int, proof: dict[str, int]) -> bool:
    expected = hash_to_scalar("register-proof", commitment, device_binding, proof["witness"])
    if proof["challenge"] != expected:
        return False
    lhs = mod_q(proof["zf"] + SYSTEM_PARAMS["h1"] * proof["zk"] + SYSTEM_PARAMS["h2"] * proof["zr"])
    rhs = mod_q(
        proof["witness"]
        + proof["challenge"] * mod_q(commitment - SYSTEM_PARAMS["h3"] * device_binding)
    )
    return lhs == rhs


def build_trace_reference(member_public_key: dict[str, int] | str) -> str:
    return sha256_hex("trace-reference", member_public_key)


def encrypt_scalar_for_ta(value: int) -> dict[str, int]:
    randomness = rand_scalar()
    return {
        "U": randomness,
        "V": mod_q(value + SYSTEM_PARAMS["ta_pk"] * randomness),
    }


def decrypt_scalar_from_ta(ciphertext: dict[str, int]) -> int:
    return mod_q(ciphertext["V"] - TA_SECRET * ciphertext["U"])


def build_revocation_trapdoor(k_secret: int) -> dict[str, int]:
    return encrypt_scalar_for_ta(k_secret)


def decrypt_revocation_trapdoor(trapdoor: dict[str, int]) -> int:
    return decrypt_scalar_from_ta(trapdoor)


def build_trace_handle(f_secret: int) -> dict[str, int]:
    trace_randomness = rand_scalar()
    return {
        "U": trace_randomness,
        "V": mod_q(f_secret + SYSTEM_PARAMS["ta_pk"] * trace_randomness),
    }


def open_trace_handle(handle: dict[str, int]) -> int:
    return decrypt_scalar_from_ta(handle)


def _credential_message_scalar(commitment: int, device_binding: int) -> int:
    return hash_to_scalar("credential-message", commitment, device_binding)


def _credential_message_exponent(credential: dict[str, Any]) -> int:
    commitment = int(credential["commitment"])
    device_binding = int(credential["device_binding"])
    if "msg_scalar" in credential or isinstance(credential.get("A"), dict):
        return _credential_message_scalar(commitment, device_binding)
    return commitment


def _credential_a_element(credential: dict[str, Any]) -> dict[str, int]:
    a_value = credential["A"]
    if isinstance(a_value, dict):
        return _parse_group_element(a_value, "G1")
    return g1_element(int(a_value))


def _credential_issuer_pk_element(credential: dict[str, Any]) -> dict[str, int]:
    issuer_pk_g2 = credential.get("issuer_pk_g2")
    if isinstance(issuer_pk_g2, dict):
        return _parse_group_element(issuer_pk_g2, "G2")
    return g2_element(int(credential["issuer_pk"]))


def issue_member_credential(commitment: int, device_binding: int) -> dict[str, int]:
    e_value = rand_scalar()
    s_value = rand_scalar()
    msg_scalar = _credential_message_scalar(commitment, device_binding)
    a_value = mod_q((1 + msg_scalar + s_value) * inv_mod_q(ISSUER_SECRET + e_value))
    return {
        "scheme": "pseudo-bbs+-pairing-v2",
        "A": g1_element(a_value),
        "e": e_value,
        "s": s_value,
        "commitment": commitment,
        "device_binding": device_binding,
        "msg_scalar": msg_scalar,
        "issuer_pk": SYSTEM_PARAMS["issuer_pk"],
        "issuer_pk_g2": g2_element(SYSTEM_PARAMS["issuer_pk"]),
        "issued_at": int(time.time()),
    }


def verify_member_credential(credential: dict[str, Any]) -> bool:
    try:
        a_value = _credential_a_element(credential)
        e_value = int(credential["e"])
        s_value = int(credential["s"])
        commitment = int(credential["commitment"])
        device_binding = int(credential["device_binding"])
        issuer_pk = int(credential["issuer_pk"])
        issuer_pk_g2 = _credential_issuer_pk_element(credential)
    except (KeyError, TypeError, ValueError):
        return False
    if issuer_pk != SYSTEM_PARAMS["issuer_pk"]:
        return False
    if issuer_pk_g2["exp"] != SYSTEM_PARAMS["issuer_pk"]:
        return False
    msg_scalar = _credential_message_exponent(credential)
    if "msg_scalar" in credential and int(credential["msg_scalar"]) != _credential_message_scalar(commitment, device_binding):
        return False
    lhs = pairing_apply(a_value, g2_element(issuer_pk + e_value))
    rhs = pairing_apply(g1_element(1 + msg_scalar + s_value), g2_element(1))
    return lhs == rhs and device_binding >= 0


def randomize_member_credential(credential: dict[str, Any]) -> dict[str, Any]:
    a_value = _credential_a_element(credential)
    msg_scalar = _credential_message_exponent(credential)
    s_value = int(credential["s"])
    rho = rand_scalar()
    a_bar = g1_element(a_value["exp"] * rho)
    b_bar = g1_element((1 + msg_scalar + s_value) * rho)
    nym = g1_element((int(credential["commitment"]) + int(credential["device_binding"])) * rho)
    issuer_pair = pairing_apply(a_bar, g2_element(int(credential["issuer_pk"])))
    e_pair = pairing_apply(a_bar, g2_element(int(credential["e"])))
    nym_pair = pairing_apply(nym, g2_element(1))
    return {
        "A_bar": a_bar,
        "B_bar": b_bar,
        "nym": nym,
        "show_checksum": sha256_hex("credential-show", issuer_pair, e_pair, nym_pair, a_bar, b_bar, nym),
    }


def verify_randomized_member_credential(
    credential: dict[str, Any],
    credential_show: dict[str, Any],
) -> bool:
    try:
        a_bar = _parse_group_element(credential_show["A_bar"], "G1")
        b_bar = _parse_group_element(credential_show["B_bar"], "G1")
        nym = _parse_group_element(credential_show["nym"], "G1")
        e_value = int(credential["e"])
        issuer_pk = int(credential["issuer_pk"])
        expected_checksum = str(credential_show["show_checksum"])
    except (KeyError, TypeError, ValueError):
        return False
    issuer_pair = pairing_apply(a_bar, g2_element(issuer_pk))
    e_pair = pairing_apply(a_bar, g2_element(e_value))
    nym_pair = pairing_apply(nym, g2_element(1))
    checksum = sha256_hex("credential-show", issuer_pair, e_pair, nym_pair, a_bar, b_bar, nym)
    if checksum != expected_checksum:
        return False
    lhs = pairing_apply(a_bar, g2_element(issuer_pk + e_value))
    rhs = pairing_apply(b_bar, g2_element(1))
    return lhs == rhs


def build_revocation_tag(version: int, domain: str, k_secret: int) -> int:
    tag_base = hash_to_scalar("revocation-tag", domain, version)
    return mod_q(tag_base * k_secret)


def build_strong_auth_proof(
    credential: dict[str, Any],
    domain: str,
    version: int,
    nonce: str,
    f_secret: int,
    k_secret: int,
    blind_r: int,
    trace_handle: dict[str, int],
    revocation_tag: int,
) -> dict[str, Any]:
    wf = rand_scalar()
    wk = rand_scalar()
    wr = rand_scalar()
    wt = rand_scalar()
    credential_show = randomize_member_credential(credential)
    t_cred = mod_q(wf + SYSTEM_PARAMS["h1"] * wk + SYSTEM_PARAMS["h2"] * wr)
    tag_base = hash_to_scalar("revocation-tag", domain, version)
    t_tag = mod_q(tag_base * wk)
    t_handle_u = wt
    t_handle_v = mod_q(SYSTEM_PARAMS["ta_pk"] * wt + wf)
    challenge = hash_to_scalar(
        "strong-auth-proof",
        domain,
        version,
        nonce,
        revocation_tag,
        trace_handle,
        credential_show,
        t_cred,
        t_tag,
        t_handle_u,
        t_handle_v,
    )
    return {
        "t_cred": t_cred,
        "t_tag": t_tag,
        "t_handle_u": t_handle_u,
        "t_handle_v": t_handle_v,
        "credential_show": credential_show,
        "challenge": challenge,
        "zf": mod_q(wf + challenge * f_secret),
        "zk": mod_q(wk + challenge * k_secret),
        "zr": mod_q(wr + challenge * blind_r),
        "zt": mod_q(wt + challenge * trace_handle["U"]),
    }


def verify_strong_auth_proof(
    credential: dict[str, Any],
    domain: str,
    version: int,
    nonce: str,
    tpm_pub_pem: str,
    revocation_tag: int,
    trace_handle: dict[str, int],
    proof: dict[str, Any],
) -> bool:
    try:
        if not verify_member_credential(credential):
            return False
        device_binding = build_device_binding(tpm_pub_pem)
        if int(credential["device_binding"]) != device_binding:
            return False
        if not verify_randomized_member_credential(credential, proof["credential_show"]):
            return False
        expected = hash_to_scalar(
            "strong-auth-proof",
            domain,
            version,
            nonce,
            revocation_tag,
            trace_handle,
            proof["credential_show"],
            proof["t_cred"],
            proof["t_tag"],
            proof["t_handle_u"],
            proof["t_handle_v"],
        )
        if expected != proof["challenge"]:
            return False

        commitment_target = mod_q(int(credential["commitment"]) - SYSTEM_PARAMS["h3"] * device_binding)
        lhs_cred = mod_q(proof["zf"] + SYSTEM_PARAMS["h1"] * proof["zk"] + SYSTEM_PARAMS["h2"] * proof["zr"])
        rhs_cred = mod_q(proof["t_cred"] + proof["challenge"] * commitment_target)

        tag_base = hash_to_scalar("revocation-tag", domain, version)
        lhs_tag = mod_q(tag_base * proof["zk"])
        rhs_tag = mod_q(proof["t_tag"] + proof["challenge"] * revocation_tag)

        lhs_handle_u = proof["zt"]
        rhs_handle_u = mod_q(proof["t_handle_u"] + proof["challenge"] * trace_handle["U"])

        lhs_handle_v = mod_q(SYSTEM_PARAMS["ta_pk"] * proof["zt"] + proof["zf"])
        rhs_handle_v = mod_q(proof["t_handle_v"] + proof["challenge"] * trace_handle["V"])
        return (
            lhs_cred == rhs_cred
            and lhs_tag == rhs_tag
            and lhs_handle_u == rhs_handle_u
            and lhs_handle_v == rhs_handle_v
        )
    except (KeyError, TypeError, ValueError):
        return False


def _token_mac(payload: dict[str, Any]) -> str:
    return base64.urlsafe_b64encode(
        hmac.new(RSU_TOKEN_KEY, canonical_json(payload), hashlib.sha256).digest()
    ).decode("ascii").rstrip("=")


def issue_token(domain: str, version: int, auth_cycle: int, tpm_pub_pem: str, event_id: str) -> dict[str, Any]:
    now_ts = int(time.time())
    payload = {
        "token_id": sha256_hex("token-id", event_id, now_ts, secrets.token_hex(8)),
        "domain": domain,
        "version": version,
        "auth_cycle": auth_cycle,
        "issued_at": now_ts,
        "expires_at": now_ts + TOKEN_TTL_SECONDS,
        "holder_binding": sha256_hex("token-holder", tpm_pub_pem),
        "default_domain": DEFAULT_DOMAIN,
        "event_id": event_id,
    }
    return {"payload": payload, "sig": _token_mac(payload)}


def verify_token(token: dict[str, Any], tpm_pub_pem: str | None = None) -> tuple[bool, str]:
    try:
        payload = token["payload"]
        sig = token["sig"]
    except (KeyError, TypeError):
        return False, "malformed-token"
    if not hmac.compare_digest(sig, _token_mac(payload)):
        return False, "invalid-token-signature"
    now_ts = int(time.time())
    if int(payload["expires_at"]) < now_ts:
        return False, "token-expired"
    if tpm_pub_pem is not None:
        expected = sha256_hex("token-holder", tpm_pub_pem)
        if payload["holder_binding"] != expected:
            return False, "token-holder-mismatch"
    return True, "ok"

