"""One standalone integration check. Run with .venv/bin/python -m macOS.smoke after build.sh."""
import base64
import hashlib
import json
import subprocess
import sys
from pathlib import Path

from cryptography.hazmat.primitives import serialization

from tests.conftest import assert_all_signatures_ok, make_identity, make_pdf


def encode(data):
    return base64.b64encode(data).decode()


def main():
    app = Path(sys.argv[1]) if len(sys.argv) > 1 else Path(".build/ePodpisy.app")
    resources = (app / "Contents/Resources").resolve(strict=True)
    suffix = hashlib.sha256(str(resources).encode()).hexdigest()[:10]
    test = Path(f".build/Synthetic-{suffix}.app/Contents")
    (test / "MacOS").mkdir(exist_ok=True, parents=True)
    if not (test / "Resources").exists():
        (test / "Resources").symlink_to(resources)
    assert (test / "Resources").resolve() == resources
    binary = test / "MacOS/Synthetic"
    subprocess.run([
        "swiftc", "-module-cache-path", ".build/modules", "-parse-as-library", "-o", str(binary),
        "macOS/Profile.swift", "macOS/Security.swift", "macOS/Engine.swift", "macOS/tests/Native.swift",
    ], check=True)
    identity = make_identity()
    source = make_pdf(pages=2, rotate=90, text="Synthetic contract")
    key = identity.key.private_bytes(
        serialization.Encoding.DER, serialization.PrivateFormat.TraditionalOpenSSL,
        serialization.NoEncryption(),
    )
    fixture = dict(pdf=encode(source), cert=encode(identity.asn1_cert.dump()), rsa=encode(key))
    fixture.update(p12=encode(identity.p12), other=encode(make_identity().p12), password=identity.password)
    result = subprocess.run([str(binary)], input=json.dumps(fixture).encode(), stdout=subprocess.PIPE,
                            timeout=100, check=True).stdout
    assert_all_signatures_ok(result, identity, expected=1)
    Path(".build/sample.pdf").write_bytes(source)
    Path(".build/signed.pdf").write_bytes(result)
    print("Verified native preview, trust rejection, SecKey signing and embedded PDF signature.")


if __name__ == "__main__":
    main()
