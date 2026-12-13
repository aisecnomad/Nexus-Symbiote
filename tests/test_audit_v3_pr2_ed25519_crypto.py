"""Adversarial regression suite for v0.3.x audit PR 2: Ed25519 RFC 8032, receipts & crypto."""

from __future__ import annotations

import base64
import hashlib
import json
import os
from datetime import UTC, datetime
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest
from click.testing import CliRunner
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from nexus_symbiote import attestation_cli as attestation_cli_mod
from nexus_symbiote import runtime_cli as runtime_cli_mod
from nexus_symbiote.attestation import (
    AttestationError,
    build_statement,
    sign_statement,
    verify_attestation,
)
from nexus_symbiote.cli import main
from nexus_symbiote.core.hashing import open_directory_nofollow
from nexus_symbiote.runtime import (
    _ED25519_SMALL_ORDER_POINTS,
    AuthorizationError,
    Decision,
    is_valid_ed25519_public_key,
    key_id,
    validate_ed25519_public_key,
)
from nexus_symbiote.runtime_receipts import ReceiptChainSink, ReceiptError
from nexus_symbiote.utils import crypto as crypto_mod


def _ed25519_spki_pem(raw32: bytes) -> bytes:
    der = bytes.fromhex("302a300506032b6570032100") + raw32
    b64 = base64.b64encode(der).decode("ascii")
    return f"-----BEGIN PUBLIC KEY-----\n{b64}\n-----END PUBLIC KEY-----\n".encode("ascii")


def _edwards_double(x: int, y: int, p: int, d: int) -> tuple[int, int]:
    xy = (x * y) % p
    x2 = (x * x) % p
    y2 = (y * y) % p
    dx2y2 = (d * x2 * y2) % p
    nx = (2 * xy * pow((1 + dx2y2) % p, -1, p)) % p
    ny = ((y2 + x2) * pow((1 - dx2y2) % p, -1, p)) % p
    return nx, ny


def test_ed25519_rfc8032_validation_blocks_noncanonical_torsion_negzero_and_offcurve_keys(
    tmp_path: Path,
) -> None:
    valid_priv = Ed25519PrivateKey.generate()
    valid_pub = valid_priv.public_key()
    assert validate_ed25519_public_key(valid_pub) == valid_pub.public_bytes(
        Encoding.Raw, PublicFormat.Raw
    )
    assert is_valid_ed25519_public_key(valid_pub) is True
    assert is_valid_ed25519_public_key("not-a-key") is False

    # Mathematically verify all 8 entries in _ED25519_SMALL_ORDER_POINTS satisfy [8]P == (0, 1).
    p = (1 << 255) - 19
    d = (-121665 * pow(121666, -1, p)) % p
    assert len(_ED25519_SMALL_ORDER_POINTS) == 8
    for pt_bytes in _ED25519_SMALL_ORDER_POINTS:
        enc = int.from_bytes(pt_bytes, "little")
        y_coord = enc & ((1 << 255) - 1)
        x_sign = (enc >> 255) & 1
        u = (y_coord * y_coord - 1) % p
        v = (d * y_coord * y_coord + 1) % p
        x2 = (u * pow(v, -1, p)) % p
        x_coord = pow(x2, (p + 3) // 8, p)
        if (x_coord * x_coord) % p != x2:
            x_coord = (x_coord * pow(2, (p - 1) // 4, p)) % p
        if (x_coord & 1) != x_sign:
            x_coord = (p - x_coord) % p
        assert (-x_coord * x_coord + y_coord * y_coord) % p == (
            1 + d * x_coord * x_coord * y_coord * y_coord
        ) % p
        qx, qy = x_coord, y_coord
        for _ in range(3):
            qx, qy = _edwards_double(qx, qy, p, d)
        assert (qx, qy) == (0, 1)

    invalid_encodings = [
        p.to_bytes(32, "little"),  # non-canonical y >= p
        (1 | (1 << 255)).to_bytes(32, "little"),  # negative zero x=0, x_0=1 at y=1
        ((p - 1) | (1 << 255)).to_bytes(32, "little"),  # negative zero x=0, x_0=1 at y=p-1
        (2).to_bytes(32, "little"),  # off-curve point (Legendre(u/v) == -1)
        *sorted(_ED25519_SMALL_ORDER_POINTS),  # all 8 canonical small-order torsion points
    ]
    assert len(invalid_encodings) == 12

    for idx, bad_raw in enumerate(invalid_encodings):
        bad_pub = Ed25519PublicKey.from_public_bytes(bad_raw)
        assert is_valid_ed25519_public_key(bad_pub) is False
        with pytest.raises(AuthorizationError):
            validate_ed25519_public_key(bad_pub)
        with pytest.raises(AuthorizationError):
            key_id(bad_pub)

        pem_file = tmp_path / f"bad_{idx}.pub"
        pem_file.write_bytes(_ed25519_spki_pem(bad_raw))
        with pytest.raises(Exception, match="canonical Ed25519"):
            attestation_cli_mod._load_trusted_public(pem_file)
        with pytest.raises(Exception, match="canonical Ed25519"):
            runtime_cli_mod._load_public(pem_file)

    # Also verify attestation.sign_statement, verify_attestation, ReceiptChainSink, and
    # vex_decisions._load_trusted_keys reject low-order and mixed-order (A + T_2) keys.
    identity_pub = Ed25519PublicKey.from_public_bytes((1).to_bytes(32, "little"))
    identity_spki_kid = hashlib.sha256(
        identity_pub.public_bytes(Encoding.DER, PublicFormat.SubjectPublicKeyInfo)
    ).hexdigest()
    now = datetime(2026, 12, 13, 6, 0, tzinfo=UTC)
    payload = b'{"inventory": "test"}'
    stmt = build_statement(payload, name="inventory.json", purpose="generated", signed_at=now)
    bad_signer: Any = SimpleNamespace(
        public_key=lambda: identity_pub, sign=lambda _msg: b"\x00" * 64
    )
    with pytest.raises(AttestationError):
        sign_statement(stmt, [bad_signer])
    env = sign_statement(stmt, [valid_priv])
    with pytest.raises(AttestationError):
        verify_attestation(
            env,
            payload,
            purpose="generated",
            trusted_keys={identity_spki_kid: identity_pub},
            now=now,
        )

    with pytest.raises(ReceiptError, match="canonical Ed25519"):
        ReceiptChainSink(tmp_path / "receipts.jsonl", signer=bad_signer)

    # Mixed-order public key A + T_2 (adding order-2 point (0, p - 1) negates (x, y) mod p)
    # must be rejected so one private scalar cannot satisfy multiple SPKI key_ids.
    valid_raw = valid_pub.public_bytes(Encoding.Raw, PublicFormat.Raw)
    prime = (1 << 255) - 19
    encoded_valid = int.from_bytes(valid_raw, "little")
    y_valid = encoded_valid & ((1 << 255) - 1)
    sign_valid = encoded_valid >> 255
    # Adding T_2 = (0, -1) on twisted Edwards curve yields (-x, -y), flipping both y -> p - y and x's parity.
    mixed_y = (prime - y_valid) % prime
    mixed_sign = sign_valid ^ 1
    mixed_raw = (mixed_y | (mixed_sign << 255)).to_bytes(32, "little")
    mixed_pub = Ed25519PublicKey.from_public_bytes(mixed_raw)
    assert not is_valid_ed25519_public_key(mixed_pub)
    with pytest.raises(AuthorizationError):
        validate_ed25519_public_key(mixed_pub)
    with pytest.raises(AuthorizationError):
        key_id(mixed_pub)

    from nexus_symbiote.vex_decisions import VEXDecisionError, _load_trusted_keys

    mixed_pem = tmp_path / "mixed.pub"
    mixed_pem.write_bytes(_ed25519_spki_pem(mixed_raw))
    with pytest.raises(VEXDecisionError, match="canonical Ed25519"):
        _load_trusted_keys([mixed_pem])


def test_runtime_verify_receipts_require_authenticated_and_rejects_shared_parent_dir(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import stat as stat_mod

    shared_dir = tmp_path / "shared_parent"
    shared_dir.mkdir(mode=0o700)
    shared_stat = os.stat(shared_dir)
    real_fstat = os.fstat

    def _spoof_fstat(mode_override: int | None = None, uid_override: int | None = None) -> Any:
        def _fake(fd: int) -> os.stat_result:
            info = real_fstat(fd)
            if (info.st_dev, info.st_ino) == (shared_stat.st_dev, shared_stat.st_ino):
                fields = list(info)
                if mode_override is not None:
                    fields[stat_mod.ST_MODE] = stat_mod.S_IFDIR | mode_override
                if uid_override is not None:
                    fields[stat_mod.ST_UID] = uid_override
                return os.stat_result(fields)
            return info

        return _fake

    # Simulated world-writable (0o777) and foreign-owned parent directories fail closed
    # without creating a world-writable directory on disk.
    monkeypatch.setattr(os, "fstat", _spoof_fstat(mode_override=0o777))
    with pytest.raises(ReceiptError, match="world-writable"):
        ReceiptChainSink(shared_dir / "receipts.jsonl")

    monkeypatch.setattr(os, "fstat", _spoof_fstat(uid_override=shared_stat.st_uid + 1))
    with pytest.raises(ReceiptError, match="owned by the current user"):
        ReceiptChainSink(shared_dir / "receipts.jsonl")
    monkeypatch.undo()

    # Real POSIX group-writable non-sticky (0o770) parent directory fails closed.
    shared_dir.chmod(0o770)
    try:
        if os.stat(shared_dir).st_mode & 0o020:
            with pytest.raises(ReceiptError, match="group-writable"):
                ReceiptChainSink(shared_dir / "receipts.jsonl")
    finally:
        shared_dir.chmod(0o700)

    log_dir = tmp_path / "logs"
    log_dir.mkdir(mode=0o700)
    key_dir = tmp_path / "keys"
    key_dir.mkdir(mode=0o700)

    clean_log = log_dir / "clean_receipts.jsonl"
    decision = Decision(
        admitted=False,
        reason="denied",
        time=datetime(2026, 12, 13, 6, 0, tzinfo=UTC),
        server_id="srv",
        tool_name="read_docs",
        action="read",
        resource="doc://readme",
    )
    sink = ReceiptChainSink(clean_log)
    sink(decision)

    runner = CliRunner()
    # Default keyless verification stays exit 0 with signature_verified: null.
    ok_res = runner.invoke(main, ["runtime", "verify-receipts", str(clean_log)])
    assert ok_res.exit_code == 0, ok_res.output

    # --require-authenticated fails closed when no --public-key is supplied.
    strict_res = runner.invoke(
        main, ["runtime", "verify-receipts", "--require-authenticated", str(clean_log)]
    )
    assert strict_res.exit_code != 0
    assert "--require-authenticated requires at least one --public-key" in strict_res.output

    # --require-authenticated with a public key fails on an unsigned receipt chain, and passes on a signed chain.
    priv = Ed25519PrivateKey.generate()
    pub_path = key_dir / "receipt.pub"
    pub_path.write_bytes(
        priv.public_key().public_bytes(Encoding.PEM, PublicFormat.SubjectPublicKeyInfo)
    )
    pub_path.chmod(0o600)

    unsigned_fail = runner.invoke(
        main,
        [
            "runtime",
            "verify-receipts",
            "--require-authenticated",
            "--public-key",
            str(pub_path),
            str(clean_log),
        ],
    )
    assert unsigned_fail.exit_code != 0

    signed_log = log_dir / "signed_receipts.jsonl"
    signed_sink = ReceiptChainSink(signed_log, signer=priv)
    signed_sink(decision)
    signed_ok = runner.invoke(
        main,
        [
            "runtime",
            "verify-receipts",
            "--require-authenticated",
            "--public-key",
            str(pub_path),
            str(signed_log),
        ],
    )
    assert signed_ok.exit_code == 0, signed_ok.output


def test_crypto_rekor_missing_proof_oms_cross_subdir_and_execute_only_ancestor_traversal(
    tmp_path: Path,
) -> None:
    fake_bundle_cls = type("FakeBundle", (), {"__module__": "sigstore.models"})
    fake_bundle = fake_bundle_cls()
    details, err = crypto_mod._extract_rekor_checkpoint_details(fake_bundle)
    assert details == {}
    assert err == "Rekor inclusion proof is missing from Sigstore bundle"

    # Non-sigstore local test stubs without inclusion_proof remain tolerated.
    stub_details, stub_err = crypto_mod._extract_rekor_checkpoint_details(SimpleNamespace())
    assert stub_details == {}
    assert stub_err is None

    digest_a = "a" * 64
    statement = json.dumps(
        {
            "_type": "https://in-toto.io/Statement/v1",
            "subject": [{"name": "repo-model", "digest": {"sha256": "b" * 64}}],
            "predicateType": next(iter(crypto_mod.OMS_PREDICATE_TYPES)),
            "predicate": {
                "resources": [
                    {
                        "name": "sub_b/weights.safetensors",
                        "algorithm": "sha256",
                        "digest": digest_a,
                    }
                ]
            },
        }
    ).encode("utf-8")

    # Cross-subdirectory mismatch ("sub_a/..." vs "sub_b/...") must fail closed.
    cross_err = crypto_mod._verify_oms_statement(
        "application/vnd.in-toto+json",
        statement,
        digest_a,
        artifact_name="sub_a/weights.safetensors",
    )
    assert cross_err == "OpenSSF Model Signing manifest does not list the inspected artifact"

    # Exact path match succeeds.
    exact_err = crypto_mod._verify_oms_statement(
        "application/vnd.in-toto+json",
        statement,
        digest_a,
        artifact_name="sub_b/weights.safetensors",
    )
    assert exact_err is None

    # Execute-only (0100) intermediate directory traversal succeeds for readable leaf directories
    # and refuses symlinks at or beneath the execute-only ancestor.
    exec_only = tmp_path / "exec_ancestor"
    leaf = exec_only / "leaf"
    leaf.mkdir(parents=True)
    linked_leaf = exec_only / "linked_leaf"
    linked_leaf.symlink_to(leaf)
    linked_ancestor = tmp_path / "linked_ancestor"
    linked_ancestor.symlink_to(exec_only)
    os.chmod(exec_only, 0o100)
    try:
        fd = open_directory_nofollow(leaf)
        try:
            assert os.fstat(fd).st_ino == os.stat(leaf).st_ino
        finally:
            os.close(fd)
        with pytest.raises(OSError):
            open_directory_nofollow(linked_leaf)
        with pytest.raises(OSError):
            open_directory_nofollow(linked_ancestor / "leaf")
    finally:
        os.chmod(exec_only, 0o700)
