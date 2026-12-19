# Keboola eSignature

Sign PDF documents with your own P12/PFX certificate, on your own computer.

For the native macOS app with Keychain, Touch ID and signature profiles, see
[macOS setup and security notes](macOS/README.md). The web version below is a separate legacy
workflow. Only the native app keeps the signing key out of the PDF process.
In macOS 0.3 the one-time P12 flow works with Touch ID. Direct Keychain signing
remains unfinished. See the [outstanding work](macOS/README.md#co-zbývá).

## Web editor

eSignature is a small local web app: a PDF-viewer-like editor where you place visible signatures
and initials on the pages, and a signer that adds cryptographically valid PDF signatures
(via pyHanko) behind those marks. The app listens on `127.0.0.1` only, and the document and
certificate are held in memory just for the request. Optional online CRL checks and timestamping
contact only services configured on the server; timestamping sends a digest, not the PDF.

![Keboola eSignature editor](docs/screenshot.png)

## Features

- **Continuous-scroll viewer** – all pages in one column, rendered lazily by PDF.js; zoom in/out
  or fit to width.
- **Click to place, drag to move** – arm "Add signature", click where it should go, drag it to
  adjust. Arrow keys nudge by 1 pt (Shift: 10 pt), Delete removes it.
- **Multiple signatures** – each visible signature is its own cryptographic signature; all of them
  stay valid. The mark is the signature field's appearance, upright on rotated pages too.
- **Initials (paraph)** – one shared initials mark in an explicit corner (bottom right or bottom
  left) with margins in points, on all pages, all except the last, or a custom page list. Dragging
  it on any page moves it on every selected page. Pages where it would not fit are listed and
  signing is blocked until fixed. Initials are visual marks drawn into the page and covered by the
  document's signature(s), not separate signatures; a document with initials only gets one
  invisible signature.
- **Protocol page** – optional summary page with certificate and signature details.
- **Lock after signing** – the last signature requests that no further changes are made
  (enforcement depends on the PDF viewer).
- **Counter-signing** – add your signature to a contract the other party already signed; their
  signature stays valid (see [Counter-signing signed PDFs](#counter-signing-signed-pdfs)).
- **Validate signatures** – check the integrity, cryptographic validity and subsequent changes
  for each existing signature without selecting a certificate. With explicitly configured trust
  roots, certificate chains are checked at the current time. Online CRL checks are optional.
- **Timestamp** – optionally add a timestamp using a configured HTTPS timestamp service. Without
  a service and trust roots configured, the option is unavailable.

## Run it

Requirements: Python 3.11+ and [uv](https://docs.astral.sh/uv/).

```bash
git clone https://github.com/keboola/esignature.git
cd esignature
uv run esignature
```

Then open <http://127.0.0.1:8501>. Stop it with Ctrl+C.

### Configuration

All settings are optional environment variables with safe defaults. An invalid value stops the
app at startup with a message naming the variable.

| Variable | Default | Meaning |
|---|---|---|
| `ESIGN_HOST` | `127.0.0.1` | Bind address; only `127.0.0.1` or `localhost` are accepted |
| `ESIGN_PORT` | `8501` | Port |
| `ESIGN_MAX_PDF_MB` | `50` | Largest PDF accepted |
| `ESIGN_MAX_P12_KB` | `256` | Largest certificate file accepted |
| `ESIGN_MAX_PLACEMENTS` | `1000` | Most signatures + initials in one signing |
| `ESIGN_MAX_IN_FLIGHT` | `2` | Requests handled at once; more get "busy, try again" |
| `ESIGN_BODY_TIMEOUT_S` | `30` | Seconds allowed to upload a request; slower uploads are cut off |
| `ESIGN_MAX_REVISIONS` | `100` | Most revisions (incremental updates) an input PDF may have; each one is analysed when counter-signing |
| `ESIGN_MAX_EXISTING_SIGNATURES` | `20` | Most signatures a document may already have to be counter-signed (each one is validated before and after signing) |
| `ESIGN_TRUST_ROOTS` | unset | Path to a PEM bundle of explicitly trusted certificate roots |
| `ESIGN_INTERMEDIATE_CERTS` | unset | Path to a PEM bundle of intermediate certificates |
| `ESIGN_CRL_URLS` | unset | JSON array of up to 8 explicitly configured HTTPS CRL URLs |
| `ESIGN_TSA_URL` | unset | HTTPS timestamp service URL; no provider is assumed |
| `ESIGN_TSA_USERNAME`, `ESIGN_TSA_PASSWORD` | unset | Optional timestamp service basic credentials; set both or neither |
| `ESIGN_TSA_TRUST_ROOTS` | unset | PEM trust roots for the timestamp service; defaults to the general roots |

URLs cannot include credentials or fragments. The app does not fetch URLs found in documents or
certificates. Configure roots and CRL services before selecting online revocation checks; configure
a timestamp service and its trust roots before selecting timestamping. Protect credential-bearing
environment variables from other users on the computer.

Online revocation checking uses only the configured CRLs; it does not use OCSP. A requested
timestamp is checked against the configured timestamp roots before the signed file is returned;
revocation is a separate, explicitly requested validation check. The app does not create PAdES
LT or LTA signatures or establish historical long-term validation.

## How to use

1. **Document** – choose a PDF (or drop it onto the page area). It is read once and opened in
   the browser; signing uses exactly those bytes, even if the file changes on disk later.
   Optionally click **Validate signatures** to check the selected PDF using the local server;
   no signing certificate is needed. Certificate chain validation uses only configured roots and
   checks the current time; revocation is not checked unless you explicitly enable the online
   option. An unknown or unchecked result is not a successful check. The online option contacts
   the configured CRL services.
2. **Certificate** – choose your `.p12`/`.pfx` file and type its password (leave it empty if the
   certificate has none). Click **Check certificate**. The browser sends the P12 and password to
   the local service at this step and when signing. The editor clears them after successful signing
   or five minutes of inactivity. This cannot guarantee erasure from memory.
3. **Options** – add a protocol page, lock the PDF, and optionally request a timestamp. The
   timestamp service receives a digest of the signed data, not the PDF. A requested timestamp
   must succeed for signing to complete.
4. **Place** – click "Add signature", then click on a page. Drag the box to fine-tune it, or
   select it and use the arrow keys. Turn on "Initials on pages" for a paraph on each page.
   The boxes show a preview; the real mark contains your name, the signing time and a link.
5. **Sign** – click "Sign document", then "Download signed PDF".

Encrypted PDFs and pages with a /Rotate that is not a multiple of 90 degrees are rejected with a
clear message.

## Counter-signing signed PDFs

If the PDF is already signed (for example a contract you received signed by the other party), you
can add your own signature(s) and every earlier signature stays valid:

1. Open the PDF and place your signature(s) as usual. If the document contains signature fields,
   the editor says so (the browser cannot tell whether they are filled, so it does not block
   anything yet).
2. Click **Sign**. The app checks the document. If it is already signed and you placed only
   signatures, it is signed right away. If you also turned on initials or the protocol page, the
   editor switches to *signed mode* instead: both are switched off (with a note next to each),
   your placements are kept, and you click **Sign** again to add your signature.
3. Download the result. It is the original file byte for byte, with your signature(s) appended as
   incremental updates.

Why initials and the protocol page are not available: both change page content or add pages,
which an existing signature does not allow. Your full signatures are added as new signature
fields whose appearance is your mark, which approval signatures permit.

**What cannot be counter-signed, in plain words:**

- **Documents certified by another tool.** Many e-signature services (for example DocuSign or
  Adobe Sign completion certificates) *certify* the final document. A certification states which
  changes are allowed afterwards, and standard validators report a newly added visible signature
  as a disallowed change. Adding yours would make their seal look broken, so the app refuses.
- **Signed documents that were re-saved or edited after signing** (for example "Save as" in a
  viewer, or a tool that re-writes the whole file). The original signature then no longer matches
  the file, or the file contains changes the signature does not allow. Ask the sender for the
  original signed file; if the earlier signatures do not need to stay valid, print the document to
  a new PDF and sign that.

Documents that cannot be counter-signed safely are refused with a specific message:

- **Certified or locked** – certified documents (any DocMDP permission), approval signatures
  with a `/Lock` permission, and signatures whose field lock (FieldMDP) covers new fields. Adding
  a visible signature would be reported as a disallowed change by standard validators.
- **Existing signatures not intact** – an earlier signature is already broken, the document was
  changed after signing in a way the signature does not permit (page content, appearance,
  rotation), or a signature was removed or replaced by another one under the same field name.
- **Signature that cannot be checked** – an unsupported signature format (`/SubFilter`), or a
  signature field without a name.
- **Damaged PDF that may contain signatures** – a file that only parses after repair is repaired
  and signed only if its raw bytes show no sign of a signature (signature names, even written with
  `#xx` escapes) and no compressed object streams, which could hide one. Otherwise repairing it
  could break a signature, so it is refused; re-save it with another PDF tool first.
- **Too many signatures or revisions** – more than `ESIGN_MAX_EXISTING_SIGNATURES` signatures, or
  more than `ESIGN_MAX_REVISIONS` revisions (this limit applies to every input, signed or not).

Document timestamps are kept valid like signatures. After signing, the app re-validates every
original signature and refuses to return a file in which any of them would be broken.

Limits: counter-signing checks existing signatures for integrity and permitted changes; it does
not require their certificates to be trusted. Validation reports certificate chain and revocation
separately. Current-time checks do not establish historical validity, legal qualification, or
long-term validity. Your new mark is opaque, so
a placement that overlaps an existing signature is flagged with a warning; signing is still
allowed.

## Security notes

- Listens on loopback only and rejects requests whose `Host` header is not `127.0.0.1` or
  `localhost` (protects against DNS rebinding).
- Every API call must come from the app's own page: the exact `Origin` and a random per-launch
  token (embedded in the page) are required; there is no CORS.
- Upload size is capped while the body streams in, uploads are kept in memory (never written to a
  temporary file), and only a few requests are admitted at a time.
- All PDF and certificate work runs on a single worker thread.
- Responses are `Cache-Control: no-store` with a strict Content-Security-Policy; certificate and
  file names are always shown as plain text.
- No request bodies, passwords or documents are logged or stored. This is "no persistence by the
  app", not secure memory erasure: Python and browser memory or OS swap are outside its control.
- PDF.js (5.7.284) is vendored under `static/vendor/pdfjs/`, so the editor works fully offline.

## Development

```bash
uv sync --locked --all-groups
uv run playwright install chromium   # once, for the browser tests
uv run pytest                        # signer, API and browser end-to-end tests
uv run ruff check
```

Install `qpdf` and Poppler (`poppler-utils` on Ubuntu) to run every unit test. The linearized-PDF
test needs `qpdf` because PyMuPDF 2.0 no longer writes linearized files. Independent signature
checks need Poppler's `pdfsig`; these tests use generated certificates and synthetic PDFs only,
disable certificate/online OCSP checks, and verify that tampering is detected.

### Continuous integration

[GitHub Actions](.github/workflows/ci.yml) runs on every pull request, on pushes to `main`, and
when started manually. It checks lint and the unit/API tests on Python 3.11, 3.12, 3.13 and 3.14,
with `qpdf` and Poppler installed. A separate Chromium job runs the browser tests against the
real local app, including signing, counter-signing and validation.

CI installs dependencies from `uv.lock` with `uv sync --locked`; dependency changes must update
the lockfile. Actions are pinned to commit hashes and uv to a fixed version. Jobs have a
read-only repository token, need no secrets or user certificates, and cancel outdated runs.

To reproduce the two test jobs locally after installing the tools above:

```bash
uv sync --locked --all-groups
uv run --no-sync ruff check .
uv run --no-sync pytest -q tests --ignore=tests/e2e
uv run --no-sync playwright install chromium
uv run --no-sync pytest -q tests/e2e --browser chromium
```

Project layout:

```
server.py      FastAPI app: security middleware, admission, API, static files, entry point
config.py      Settings from environment variables
signer.py      Signing (pyHanko + PyMuPDF): marks, protocol page, signatures, lock, counter-signing checks
geometry.py    Placement contract and page-space conversion
static/        Frontend: index.html, app.css, js/ (ES modules), vendor/pdfjs/
fonts/         Dancing Script (signature font, OFL)
tests/         pytest suite; tests/e2e/ drives the real app in Chromium
```

### Placement contract

A placement is `{page, type: "signature" | "initials", x, y}`: `page` is 0-based and `x`/`y` are
the top-left corner of the box in PDF points on the page **as displayed** (crop box, rotation
applied, origin top-left), which is exactly PDF.js's viewport at scale 1. Box sizes are fixed:
signature 150 × 50 pt, initials 50 × 35 pt. The server converts this once to PDF coordinates, for
both the initials drawn into the page and the signature field (whose widget appearance is the
signature mark, counter-rotated for the page /Rotate so it is upright as displayed).

## License

MIT for the application. Dancing Script font: SIL Open Font License 1.1 (Pablo Impallari).
PDF.js: Apache License 2.0 (`static/vendor/pdfjs/LICENSE`).
