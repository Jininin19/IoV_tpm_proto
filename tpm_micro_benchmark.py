from __future__ import annotations

import argparse
import base64
import json
import os
import statistics
import time
from datetime import datetime
from typing import Any, Callable

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from tpm_utils import TPMManager


def _now_text() -> str:
    return datetime.now().strftime("%Y-%m-%d %H:%M:%S")


def _summarize(values: list[float], precision: int = 3) -> dict[str, float | int]:
    ordered = sorted(values)
    if not ordered:
        return {"avg": 0.0, "median": 0.0, "p95": 0.0, "min": 0.0, "max": 0.0, "stddev": 0.0, "runs": 0}
    p95_index = max(0, min(len(ordered) - 1, int(len(ordered) * 0.95) - 1))
    return {
        "avg": round(statistics.mean(ordered), precision),
        "median": round(statistics.median(ordered), precision),
        "p95": round(ordered[p95_index], precision),
        "min": round(ordered[0], precision),
        "max": round(ordered[-1], precision),
        "stddev": round(statistics.pstdev(ordered), precision),
        "runs": len(ordered),
    }



def _benchmark_ms(warmup: int, runs: int, fn: Callable[[int], Any]) -> tuple[list[float], list[Any]]:
    timings: list[float] = []
    outputs: list[Any] = []
    for index in range(warmup + runs):
        t0 = time.perf_counter()
        output = fn(index)
        elapsed_ms = (time.perf_counter() - t0) * 1000
        if index >= warmup:
            timings.append(elapsed_ms)
            outputs.append(output)
    return timings, outputs


def _derive_aes_key(private_key: ec.EllipticCurvePrivateKey, peer_public_key: ec.EllipticCurvePublicKey) -> bytes:
    shared = private_key.exchange(ec.ECDH(), peer_public_key)
    return HKDF(algorithm=hashes.SHA256(), length=32, salt=None, info=b"iov-ecc-bench").derive(shared)


def _ecc_encrypt_once(recipient_public_key: ec.EllipticCurvePublicKey, plaintext: bytes) -> dict[str, bytes]:
    ephemeral_private = ec.generate_private_key(ec.SECP256R1())
    aes_key = _derive_aes_key(ephemeral_private, recipient_public_key)
    nonce = os.urandom(12)
    ciphertext = AESGCM(aes_key).encrypt(nonce, plaintext, None)
    ephemeral_public = ephemeral_private.public_key().public_bytes(Encoding.X962, PublicFormat.CompressedPoint)
    return {"ephemeral_public": ephemeral_public, "nonce": nonce, "ciphertext": ciphertext}


def _ecc_decrypt_once(recipient_private_key: ec.EllipticCurvePrivateKey, package: dict[str, bytes]) -> bytes:
    ephemeral_public_key = ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(), package["ephemeral_public"])
    aes_key = _derive_aes_key(recipient_private_key, ephemeral_public_key)
    return AESGCM(aes_key).decrypt(package["nonce"], package["ciphertext"], None)


def run_tpm_micro_benchmark(
    vehicle_id: str,
    warmup: int = 20,
    runs: int = 100,
    message_bytes: int = 256,
    skip_tpm: bool = False,
) -> dict[str, Any]:
    metrics_ms: dict[str, dict[str, float | int]] = {}
    size_bytes: dict[str, dict[str, float | int]] = {}
    tpm_mode = "skipped"

    if not skip_tpm:
        tpm = TPMManager(vehicle_id)
        init_timings, _ = _benchmark_ms(warmup, runs, lambda _: tpm.initialize())
        pem_timings, pem_outputs = _benchmark_ms(warmup, runs, lambda _: tpm.public_pem())

        sign_payload = b"A" * message_bytes
        sign_timings, signatures = _benchmark_ms(
            warmup,
            runs,
            lambda idx: tpm.sign(sign_payload + str(idx).encode("utf-8")),
        )

        raw_signature_sizes = [len(base64.b64decode(item)) for item in signatures]
        b64_signature_sizes = [len(item.encode("utf-8")) for item in signatures]
        pem_sizes = [len(str(item).encode("utf-8")) for item in pem_outputs]

        tpm_mode = tpm.describe_mode()
        metrics_ms.update(
            {
                "tpm_initialize_ms": _summarize(init_timings, precision=6),
                "tpm_public_export_ms": _summarize(pem_timings, precision=6),
                "tpm_sign_ms": _summarize(sign_timings, precision=6),
            }
        )
        size_bytes.update(
            {
                "tpm_public_pem_bytes": _summarize([float(item) for item in pem_sizes]),
                "tpm_signature_raw_bytes": _summarize([float(item) for item in raw_signature_sizes]),
                "tpm_signature_b64_bytes": _summarize([float(item) for item in b64_signature_sizes]),
            }
        )

    message_pool = [(b"B" * message_bytes) + f"-{idx}".encode("utf-8") for idx in range(warmup + runs)]
    sign_private_key = ec.generate_private_key(ec.SECP256R1())
    sign_public_key = sign_private_key.public_key()
    sign_timings, sign_outputs = _benchmark_ms(warmup, runs, lambda idx: sign_private_key.sign(message_pool[idx], ec.ECDSA(hashes.SHA256())))

    verify_materials = [
        (message_pool[warmup + idx], sign_private_key.sign(message_pool[warmup + idx], ec.ECDSA(hashes.SHA256())))
        for idx in range(runs)
    ]
    verify_timings, _ = _benchmark_ms(
        0,
        runs,
        lambda idx: sign_public_key.verify(verify_materials[idx][1], verify_materials[idx][0], ec.ECDSA(hashes.SHA256())),
    )

    recipient_private_key = ec.generate_private_key(ec.SECP256R1())
    recipient_public_key = recipient_private_key.public_key()
    encrypt_timings, encrypt_outputs = _benchmark_ms(
        warmup,
        runs,
        lambda idx: _ecc_encrypt_once(recipient_public_key, message_pool[idx]),
    )
    decrypt_packages = [_ecc_encrypt_once(recipient_public_key, message_pool[warmup + idx]) for idx in range(runs)]
    decrypt_timings, _ = _benchmark_ms(0, runs, lambda idx: _ecc_decrypt_once(recipient_private_key, decrypt_packages[idx]))

    random_timings, random_outputs = _benchmark_ms(warmup, runs, lambda _: os.urandom(32))

    metrics_ms.update(
        {
            "ecc_sign_ms": _summarize(sign_timings, precision=6),
            "ecc_verify_ms": _summarize(verify_timings, precision=6),
            "ecc_encrypt_ms": _summarize(encrypt_timings, precision=6),
            "ecc_decrypt_ms": _summarize(decrypt_timings, precision=6),
            "random_32_bytes_ms": _summarize(random_timings, precision=6),
        }
    )
    size_bytes.update(
        {
            "ecc_signature_bytes": _summarize([float(len(item)) for item in sign_outputs]),
            "ecc_ephemeral_public_bytes": _summarize([float(len(item["ephemeral_public"])) for item in encrypt_outputs]),
            "ecc_ciphertext_bytes": _summarize([float(len(item["ciphertext"])) for item in encrypt_outputs]),
            "random_32_bytes_output": _summarize([float(len(item)) for item in random_outputs]),
        }
    )

    return {
        "time": _now_text(),
        "vehicle_id": vehicle_id,
        "tpm_mode": tpm_mode,
        "warmup": warmup,
        "runs": runs,
        "message_bytes": message_bytes,
        "skip_tpm": skip_tpm,
        "ecc_curve": "SECP256R1",
        "ecc_encrypt_scheme": "ecdh+hkdf+aesgcm",
        "metrics_ms": metrics_ms,
        "size_bytes": size_bytes,
    }


def print_report(result: dict[str, Any]) -> None:
    print("\n========== TPM / ECC 微基准 ==========")
    print(f"时间：{result['time']}")
    print(f"车辆节点：{result['vehicle_id']}")
    print(f"TPM运行模式：{result['tpm_mode']}")
    print(f"跳过TPM：{result['skip_tpm']}")
    print(f"ECC曲线：{result['ecc_curve']}")
    print(f"ECC加密方案：{result['ecc_encrypt_scheme']}")
    print(f"预热次数：{result['warmup']}")
    print(f"正式次数：{result['runs']}")
    print(f"消息长度：{result['message_bytes']} 字节")
    print("\n时间指标（ms）：")
    for key, value in result["metrics_ms"].items():
        print(
            f"- {key}: avg={value['avg']} ms, median={value['median']} ms, "
            f"p95={value['p95']} ms, min={value['min']} ms, max={value['max']} ms"
        )
    print("\n大小指标（bytes）：")
    for key, value in result["size_bytes"].items():
        print(
            f"- {key}: avg={value['avg']} bytes, median={value['median']} bytes, "
            f"p95={value['p95']} bytes, min={value['min']} bytes, max={value['max']} bytes"
        )
    print("\n详细结果：")
    print(json.dumps(result, ensure_ascii=False, indent=2))


def main() -> None:
    parser = argparse.ArgumentParser(description="测量 TPM、ECC 与随机数生成的微观开销")
    parser.add_argument("--vehicle-id", default="veh-001")
    parser.add_argument("--warmup", type=int, default=20)
    parser.add_argument("--runs", type=int, default=100)
    parser.add_argument("--message-bytes", type=int, default=256)
    parser.add_argument("--skip-tpm", action="store_true")
    args = parser.parse_args()

    result = run_tpm_micro_benchmark(
        vehicle_id=args.vehicle_id,
        warmup=args.warmup,
        runs=args.runs,
        message_bytes=args.message_bytes,
        skip_tpm=args.skip_tpm,
    )
    print_report(result)


if __name__ == "__main__":
    main()

