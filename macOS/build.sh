#!/bin/bash
set -euo pipefail
cd "$(dirname "$0")/.."
app="${OUTPUT_DIR:-$PWD/.build}/ePodpisy.app/Contents"
res="$app/Resources"
mkdir -p "$app/MacOS" "$res"
bash macOS/runtime.sh
if [[ ! -f "$res/runtime/bin/python3.14" ]]; then
    ditto .build/runtime/cpython-3.14.7-*/ "$res/runtime"
fi
# Mirror the generated package directory so upgrades remove obsolete wheels.
rsync -a --checksum --delete-after --exclude="/pymupdf/layout" --exclude="/onnxruntime*" --exclude="/numpy*" --exclude="/bin" --exclude="__pycache__" .build/packages/ "$res/packages/"
mkdir -p .build/ePodpisy.iconset
swift -module-cache-path .build/modules macOS/tools/Icon.swift .build/ePodpisy.iconset
iconutil -c icns .build/ePodpisy.iconset -o "$res/ePodpisy.icns"
cp macOS/Info.plist "$app/"
cp macOS/postsignum_qca4_root.cer "$res/"
cp signer.py geometry.py certificate_validation.py config.py macOS/worker.{py,sb} "$res/"
swiftc -module-cache-path .build/modules -swift-version 5 -parse-as-library -target "$(uname -m)-apple-macosx14.0" macOS/*.swift -o "$app/MacOS/ePodpisy"
codesign --force --sign - "$app/.."
