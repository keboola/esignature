"""One PDF per process. Isolated Python (-I -S), length-bounded messages on inherited pipes."""
import base64
import json
import logging
import math
import resource
import sys
from pathlib import Path

root = Path(__file__).resolve().parent
sys.path.extend([str(root), str(root / "packages")])
resource.setrlimit(resource.RLIMIT_CPU, (35, 40))
resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
logging.disable(logging.CRITICAL)


def send(**message):
    payload = json.dumps(message, separators=(",", ":")).encode()
    sys.stdout.buffer.write(len(payload).to_bytes(4, "big") + payload)
    sys.stdout.buffer.flush()


def encode(data):
    return base64.b64encode(data).decode("ascii")


def decode(value):
    return base64.b64decode(value, validate=True)


def run():
    import pymupdf

    request = json.loads(sys.stdin.buffer.readline(72 * 1024**2))
    pdf = decode(request.pop("pdf"))
    if not 0 < len(pdf) <= 50 * 1024**2:
        raise ValueError()
    index = request["page"]
    with pymupdf.open(stream=pdf, filetype="pdf") as doc:
        if doc.needs_pass or not doc.is_pdf or not 1 <= len(doc) <= 2000:
            return send(error="Vyberte nešifrované PDF s nejvýše 2 000 stránkami.")
        page = doc[index]
        width, height = page.rect.width, page.rect.height
        if not (1 <= width <= 15000 and 1 <= height <= 15000):
            raise ValueError()
        if "chain" not in request:
            zoom = min(3, math.sqrt(6_000_000 / (width * height)), 5000 / max(width, height))
            pixels = page.get_pixmap(matrix=pymupdf.Matrix(zoom, zoom))
            return send(image=encode(pixels.tobytes("png")), width=width, height=height, count=len(doc))

    from asn1crypto.x509 import Certificate
    from pyhanko.sign.signers import ExternalSigner
    from pyhanko_certvalidator.registry import SimpleCertificateStore

    from signer import PdfInputError, SigningError, sign_pdf_multiple

    class KeychainSigner(ExternalSigner):
        requested = False

        async def async_sign_raw(self, data, digest_algorithm, dry_run=False):
            if dry_run:
                return bytes(1024)
            if self.requested or digest_algorithm not in ("sha256", "sha384", "sha512"):
                raise SigningError("Unsupported signing request.")
            self.requested = True
            send(attributes=encode(data), digest=digest_algorithm)
            return decode(sys.stdin.buffer.readline(4096).strip())

    cert, *issuers = [Certificate.load(decode(c)) for c in request["chain"]]
    registry = SimpleCertificateStore()
    registry.register_multiple(issuers)
    signer = KeychainSigner(cert, registry, signature_value=1024)
    try:
        result = sign_pdf_multiple(
            pdf, b"", "", [dict(page=index, type="signature", x=request["x"], y=request["y"])],
            lock_after_signing=request["lock"], external_signer=signer,
            appearance_png=decode(request["mark"]),
        )
    except (PdfInputError, SigningError) as error:
        return send(error=str(error))
    if len(result) > 90 * 1024**2:
        raise ValueError()
    send(result=encode(result))


if __name__ == "__main__":
    try:
        run()
    except Exception:
        send(error="PDF se nepodařilo zpracovat. Zkontrolujte soubor a certifikát.")
