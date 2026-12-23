"""Regenerates the OMS fixtures with the reference implementation, so that the
signatures heim verifies in its tests were not made by heim.

    pip install model-signing==1.1.1
    python generate.py

Everything here is inert text signed by throwaway keys. The private keys exist
only in a temporary folder while this runs.
"""

import datetime as dt
import os
import pathlib
import subprocess
import sys
import tempfile

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

OUT = pathlib.Path(__file__).parent
TOOL = pathlib.Path(sys.executable).parent / "model_signing"
PEM = serialization.Encoding.PEM

# The same content as `write_skill` in tests/external.rs.
SKILL = {
    "SKILL.md": "# Demo skill\nAn inert fixture.\n",
    "references/notes.md": "Notes.\n",
    "scripts/hello.sh": "echo hello\n",
}


def day(year):
    return dt.datetime(year, 1, 1, tzinfo=dt.timezone.utc)


def certificate(name, key, issuer=None, *, ca=False, path=None, start=2026, end=2100,
                extended=None, may_issue=True):
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, name)])
    issuer_cert, issuer_key = issuer or (None, key)
    b = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer_cert.subject if issuer_cert else subject)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(day(start))
        .not_valid_after(day(end))
        .add_extension(x509.BasicConstraints(ca=ca, path_length=path), critical=True)
        .add_extension(
            x509.KeyUsage(
                digital_signature=not ca, key_cert_sign=ca and may_issue, crl_sign=ca,
                content_commitment=False, key_encipherment=False, data_encipherment=False,
                key_agreement=False, encipher_only=False, decipher_only=False,
            ),
            critical=True,
        )
    )
    if extended:
        b = b.add_extension(x509.ExtendedKeyUsage([extended]), critical=False)
    return b.sign(issuer_key, hashes.SHA256())


def main():
    with tempfile.TemporaryDirectory() as tmp:
        tmp = pathlib.Path(tmp)

        def folder(name, extra=None):
            root = tmp / name
            for rel, text in {**SKILL, **(extra or {})}.items():
                (root / rel).parent.mkdir(parents=True, exist_ok=True)
                (root / rel).write_bytes(text.encode())
            return root

        def private(key, name):
            path = tmp / f"{name}.key"
            path.write_bytes(key.private_bytes(
                PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
            return path

        def sign(method, target, out, *args):
            signature = OUT / f"{out}.sig"
            subprocess.run([TOOL, "sign", method, "--signature", signature, *args, target],
                           check=True, stdout=subprocess.DEVNULL)

        skill = folder("demo-skill")

        # Keys, one per curve OMS requires.
        curves = {"p256": ec.SECP256R1(), "p384": ec.SECP384R1(), "p521": ec.SECP521R1()}
        for name, curve in curves.items():
            key = ec.generate_private_key(curve)
            (OUT / f"key-{name}.pub").write_bytes(key.public_key().public_bytes(
                PEM, serialization.PublicFormat.SubjectPublicKeyInfo))
            path = private(key, name)
            sign("key", skill, f"key-{name}", "--private_key", path)
        key = tmp / "p256.key"

        single = tmp / "AGENTS.md"
        single.write_bytes(b"# Rules\nBe inert.\n")
        sign("key", single, "single-file", "--private_key", key)
        ignoring = folder("ignoring/demo-skill", {"cache/data.txt": "x\n"})
        sign("key", ignoring, "ignores-cache", "--private_key", key,
             "--ignore-paths", ignoring / "cache")
        linked = folder("linked/demo-skill")
        os.symlink("SKILL.md", linked / "link.md")
        sign("key", linked, "follows-symlinks", "--private_key", key, "--allow_symlinks")
        plugin = folder("demo-plugin", {f"skills/demo-skill/{k}": v for k, v in SKILL.items()})
        sign("key", plugin, "plugin", "--private_key", key)

        import model_signing
        for name, hashing in {
            "shards": model_signing.hashing.Config().use_shard_serialization(
                shard_size=1_000_000),
            "blake2b": model_signing.hashing.Config().use_file_serialization(
                hashing_algorithm="blake2"),
        }.items():
            model_signing.signing.Config().use_elliptic_key_signer(
                private_key=key).set_hashing_config(hashing).sign(skill, OUT / f"{name}.sig")

        # Certificates.
        def chain(out, root_key, *, leaf={}, middle={}, root={}):
            top = certificate("Fixture Root", root_key, ca=True, **root)
            (OUT / f"{out}.ca.pem").write_bytes(top.public_bytes(PEM))
            mid_key = ec.generate_private_key(ec.SECP384R1())
            mid = certificate("Fixture Intermediate", mid_key, (top, root_key),
                              **{"ca": True, "path": 0, **middle})
            leaf_key = ec.generate_private_key(ec.SECP256R1())
            end = certificate("Fixture Signer", leaf_key, (mid, mid_key), **leaf)
            for name, cert in {"mid": mid, "end": end}.items():
                (tmp / f"{name}.pem").write_bytes(cert.public_bytes(PEM))
            sign("certificate", skill, out, "--private_key", private(leaf_key, "leaf"),
                 "--signing_certificate", tmp / "end.pem",
                 "--certificate_chain", tmp / "mid.pem")

        p384 = lambda: ec.generate_private_key(ec.SECP384R1())
        chain("cert", p384())
        chain("cert-rsa-ca", rsa.generate_private_key(65537, 2048),
              leaf={"extended": ExtendedKeyUsageOID.CODE_SIGNING})
        chain("cert-expired", p384(), leaf={"start": 2020, "end": 2021}, middle={"start": 2020})
        chain("cert-root-expired", p384(), root={"start": 2020, "end": 2026})
        chain("cert-tls", p384(), leaf={"extended": ExtendedKeyUsageOID.SERVER_AUTH})
        chain("cert-may-not-issue", p384(), middle={"may_issue": False})
        chain("cert-path-too-long", p384(), root={"path": 0})


main()
