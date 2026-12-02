# Install or update Parametric Platform v1.8.7

Obtain the offline Platform archive and SHA256SUMS.txt from https://github.com/parametricproject/parametric/releases. Establish the authenticity of parametricprojecthq@gmail.com independently of that download channel and confirm the archive digest, internal inventory digest, current status digest and Ed25519 DER public-key fingerprint. The official root fingerprint is 498eb07bb17d2feeaf7d0e28b946e3c4ca68f950636d216c78da77c9f5a48357.

Use a standard Linux x86-64 account with trusted Node.js 24.x, Python 3.11+, OpenSSL, an accurate clock and a local filesystem supporting file locks, fsync and atomic rename exchange. Keep the medium in a permanent directory outside development checkouts. Native applications, AI clients and inference runtimes are separately installed.

Verify the archive digest before extraction. In the extracted recipient directory check the independently confirmed SHA-256 of SHA256SUMS and run `sha256sum --strict -c SHA256SUMS`. Review the applicable agreement, licensing notices, security disclosures and release notes before installation.

## Fresh installation

Run `/usr/bin/python3 -ISB parametric-start.pyz --offline "$PWD"`. Follow the security import and history-floor instructions in UPDATE.md. Open the permanent Launcher entry printed on completion. Select official editions through Components. See LOCAL-NODES.md for local development.

## Existing v1.8.6 installation

Use UPDATE.md. Keep the original standard account, XDG locations, installation identity, history and authority. Preserve unresolved operations and inspect recovery before maintenance. The update procedure prepares a generation, accepts an authenticated bridge and activates the prepared generation. Reinstalling into an empty state would lose continuity.
