"""verify_closure_receipt.py — independent Ed25519 verification of the Atomadic Omega
closure attestation.

Run it. Don't trust the screenshot. Don't trust the marketing copy. Don't trust me.
This script makes one HTTPS GET, one HTTPS GET for the issuer pubkey, performs a
single Ed25519 signature verification, and prints what the receipt actually claims.

Usage:
    pip install pynacl requests
    python verify_closure_receipt.py
    # or
    python verify_closure_receipt.py --receipt-url https://mcp.atomadic.tech/.well-known/atomadic-closure.json

It will:
  1. Fetch the closure receipt JSON.
  2. Fetch the issuer pubkey manifest.
  3. Verify the pubkey claim (Ed25519, base64url-no-pad, 32 bytes).
  4. Parse the `atc_<payload>.<sig>` attestation token.
  5. Verify the Ed25519 signature against the published pubkey.
  6. Print the signed claims so you can read them yourself.

If the verification fails, the script exits non-zero. If the receipt has been
tampered with — even one byte — the signature check fails.
"""
from __future__ import annotations

import argparse
import base64
import json
import sys
from typing import Tuple

import requests
from nacl.signing import VerifyKey
from nacl.exceptions import BadSignatureError

DEFAULT_RECEIPT_URL = "https://mcp.atomadic.tech/.well-known/atomadic-closure.json"
DEFAULT_PUBKEY_URL = "https://mcp.atomadic.tech/.well-known/atomadic-issuer-pubkey.json"
TOKEN_PREFIX = "atc_"
EXPECTED_KEY_BYTES = 32


def b64url_decode(s: str) -> bytes:
    """base64url-no-pad decode."""
    pad = "=" * ((4 - len(s) % 4) % 4)
    return base64.urlsafe_b64decode(s + pad)


def fetch_json(url: str, timeout: int = 15) -> dict:
    response = requests.get(url, timeout=timeout)
    response.raise_for_status()
    return response.json()


def extract_attestation(receipt: dict) -> Tuple[bytes, bytes]:
    """Return (payload_bytes, signature_bytes) from a receipt envelope.

    Supports two shapes: bundled (`atc_<payload>.<sig>` token) and detached
    (`payload_b64u` + `signature_b64u` fields). Atomadic publishes both for ergonomics.
    """
    token = receipt.get("attestation")
    if isinstance(token, str) and token.startswith(TOKEN_PREFIX):
        body = token[len(TOKEN_PREFIX):]
        if "." not in body:
            raise ValueError("attestation token missing '.' separator")
        payload_b64, sig_b64 = body.split(".", 1)
        return b64url_decode(payload_b64), b64url_decode(sig_b64)
    payload_b64 = receipt.get("payload_b64u")
    sig_b64 = receipt.get("signature_b64u")
    if isinstance(payload_b64, str) and isinstance(sig_b64, str):
        return b64url_decode(payload_b64), b64url_decode(sig_b64)
    raise ValueError(
        "receipt has neither 'attestation' (atc_<payload>.<sig>) nor 'payload_b64u' + 'signature_b64u'"
    )


def main() -> int:
    parser = argparse.ArgumentParser(description="Verify the Atomadic Omega closure receipt")
    parser.add_argument("--receipt-url", default=DEFAULT_RECEIPT_URL)
    parser.add_argument("--pubkey-url", default=DEFAULT_PUBKEY_URL)
    parser.add_argument(
        "--pubkey-b64",
        default="",
        help="override pubkey (base64url, no padding, 32 raw bytes). Skips pubkey fetch.",
    )
    parser.add_argument("--receipt-file", default="", help="read receipt from a local file instead of fetching")
    parser.add_argument("--quiet", action="store_true", help="only print PASS/FAIL")
    args = parser.parse_args()

    if args.receipt_file:
        with open(args.receipt_file, "r", encoding="utf-8") as handle:
            receipt = json.load(handle)
        receipt_origin = f"file:{args.receipt_file}"
    else:
        receipt = fetch_json(args.receipt_url)
        receipt_origin = args.receipt_url

    if args.pubkey_b64:
        pubkey_b64 = args.pubkey_b64
        pubkey_origin = "argv"
        pubkey_manifest = None
    else:
        pubkey_manifest = fetch_json(args.pubkey_url)
        pubkey_b64 = pubkey_manifest.get("key") or pubkey_manifest.get("pubkey_b64")
        pubkey_origin = args.pubkey_url
        if not isinstance(pubkey_b64, str):
            print(f"FAIL: pubkey manifest at {args.pubkey_url} has no 'key' or 'pubkey_b64' field")
            return 2

    pubkey_bytes = b64url_decode(pubkey_b64)
    if len(pubkey_bytes) != EXPECTED_KEY_BYTES:
        print(
            f"FAIL: decoded pubkey is {len(pubkey_bytes)} bytes (expected {EXPECTED_KEY_BYTES} for Ed25519)"
        )
        return 2

    payload_bytes, sig_bytes = extract_attestation(receipt)
    if len(sig_bytes) != 64:
        print(f"FAIL: signature is {len(sig_bytes)} bytes (Ed25519 signatures are 64 bytes)")
        return 2

    verify_key = VerifyKey(pubkey_bytes)
    try:
        verify_key.verify(payload_bytes, sig_bytes)
    except BadSignatureError:
        print("FAIL: signature does not verify against the published pubkey")
        return 1

    if args.quiet:
        print("PASS")
        return 0

    payload = json.loads(payload_bytes.decode("utf-8"))
    print("PASS — Ed25519 signature verifies against the published Atomadic issuer pubkey.")
    print(f"  receipt:     {receipt_origin}")
    print(f"  pubkey:      {pubkey_origin}")
    print(f"  pubkey_b64u: {pubkey_b64}")
    if pubkey_manifest and pubkey_manifest.get("key_id"):
        print(f"  key_id:      {pubkey_manifest['key_id']}")
    print(f"  schema:      {payload.get('schema')}")
    print(f"  issuer:      {payload.get('iss')}")
    print(f"  issued_at:   {payload.get('iat')} (unix utc)")

    closure = payload.get("closure") or {}
    operator = closure.get("closure_operator") or {}
    omega = closure.get("omega_status") or {}
    print()
    print("Receipt claims (signed):")
    print(f"  closure_met:           {closure.get('closure_met')}")
    print(f"  closure_score:         {operator.get('closure_score')}")
    print(f"  contraction_ratio:     {operator.get('contraction_ratio')}")
    print(f"  banach_condition:      {operator.get('banach_condition')}")
    print(f"  mode:                  {operator.get('mode')}")
    print(f"  fixed_point_defect:    {operator.get('fixed_point_defect')}")
    defects = operator.get("defects") or {}
    print(f"  defects (10 axes, all 0 means 'closed'):")
    for k, v in sorted(defects.items()):
        print(f"     - {k:30s} {v}")
    print()
    print("Engine snapshot at signing time:")
    print(f"  engine:                {omega.get('engine')}")
    print(f"  dna_count:             {omega.get('dna_count')}")
    print(f"  emitted_count:         {omega.get('emitted_count')}")
    print(f"  schema_count:          {omega.get('schema_count')}")
    print(f"  validation_green:      {omega.get('validation_green')}")
    print(f"  tiers:                 {omega.get('tiers')}")
    print(f"  measured_at_utc:       {closure.get('measured_at_utc')}")
    print()
    print("What this proves:")
    print("  - The published receipt was signed by the holder of the private key matching")
    print("    the published pubkey. Modify ANY byte of the payload and the signature breaks.")
    print("  - The pubkey is fetched from the same domain that serves the receipt; if you")
    print("    don't trust that domain to publish both honestly, that's a trust question,")
    print("    not a cryptographic one.")
    print("  - This script does NOT prove the engine's *behavior*. It proves the engine's")
    print("    *self-reported state at the moment of signing*, attested by a private key")
    print("    held by Atomadic. The defect-vector and contraction-ratio claims are math the")
    print("    engine ran against its own internal ledgers; reproduce them yourself by")
    print("    running the verify_closure_receipt_pure atom against your own snapshot.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
