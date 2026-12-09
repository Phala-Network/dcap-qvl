#!/usr/bin/env bash
# Push the rendered Swift package for a published release to the
# dcap-qvl-swift satellite repo. The XCFramework must already be downloadable
# from the release, so run this only after the release is published.
#
# Env: SWIFT_REPO_SSH_KEY, TAG, VERSION, CHECKSUM, SWIFT_SOURCE (path to the
# generated DcapQvl.swift), SATELLITE_REPO (default Phala-Network/dcap-qvl-swift).
set -euo pipefail
SATELLITE_REPO="${SATELLITE_REPO:-Phala-Network/dcap-qvl-swift}"
SWIFT_SOURCE="$(realpath "$SWIFT_SOURCE")"
if [[ -z "${SWIFT_REPO_SSH_KEY:-}" ]]; then
  echo "::warning::SWIFT_REPO_SSH_KEY not set — skipping satellite push. Build + checksum succeeded."
  exit 0
fi
URL="https://github.com/Phala-Network/dcap-qvl/releases/download/${TAG}/DcapQvlFFI.xcframework.zip"

# Auth via the write-enabled deploy key on dcap-qvl-swift (scoped to
# that one repo — no user-level PAT).
mkdir -p ~/.ssh
printf '%s\n' "$SWIFT_REPO_SSH_KEY" > ~/.ssh/swift_deploy
chmod 600 ~/.ssh/swift_deploy
export GIT_SSH_COMMAND="ssh -i ~/.ssh/swift_deploy -o IdentitiesOnly=yes -o StrictHostKeyChecking=accept-new"

git clone "git@github.com:${SATELLITE_REPO}.git" sat
cd sat
git config user.name  "phala-release-bot"
git config user.email "dev@phala.com"

# Replace the generated Swift sources.
rm -rf Sources/DcapQvl
mkdir -p Sources/DcapQvl
cp "$SWIFT_SOURCE" Sources/DcapQvl/DcapQvl.swift

# Render the release manifest with the remote binary target.
cat > Package.swift <<EOF
// swift-tools-version:5.7
import PackageDescription

let package = Package(
    name: "DcapQvl",
    platforms: [
        .iOS(.v13),
        .macOS(.v11),
    ],
    products: [
        .library(name: "DcapQvl", targets: ["DcapQvl"]),
    ],
    targets: [
        .binaryTarget(
            name: "DcapQvlFFI",
            url: "${URL}",
            checksum: "${CHECKSUM}"
        ),
        .target(name: "DcapQvl", dependencies: ["DcapQvlFFI"], path: "Sources/DcapQvl"),
    ]
)
EOF

git add -A
git commit -m "release: ${VERSION} (DcapQvlFFI.xcframework ${CHECKSUM})"
git tag "${VERSION}"
git push origin HEAD:master
git push origin "${VERSION}"
echo "Pushed ${SATELLITE_REPO}@${VERSION}"
