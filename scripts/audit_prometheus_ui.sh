#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
#
# Audit the Prometheus UI lock (docker/prometheus-build/ui) for HIGH and CRITICAL
# advisories. Image scanners cannot see the JavaScript inside the Prometheus binary.
#
# This runs in CI (dependency-audit), never while an image builds: installs build the
# images, so an audit in a Dockerfile lets an advisory published after a release stop
# them (SORT E103). Needs node and npm. It fails when the registry cannot be reached.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
DOCKERFILE="$ROOT/docker/Dockerfile.prometheus"
UI="$ROOT/docker/prometheus-build/ui"

# The pnpm the image builds with: its tarball and sha256 come from the ADD there.
PIN="$(grep -B1 -E 'https://registry\.npmjs\.org/pnpm/-/pnpm-[0-9.]+\.tgz' "$DOCKERFILE")"
URL="$(grep -oE 'https://registry\.npmjs\.org/pnpm/-/pnpm-[0-9.]+\.tgz' <<<"$PIN")"
SHA="$(grep -oE 'sha256:[0-9a-f]{64}' <<<"$PIN" | cut -d: -f2)"
if [ "$(wc -l <<<"$URL")" != 1 ] || [ "${#SHA}" != 64 ]; then
  echo "audit: no single pinned pnpm tarball in $DOCKERFILE" >&2
  exit 1
fi

WORK="$(mktemp -d)"
trap 'rm -r "$WORK"' EXIT
node -e '
  const [url, out] = process.argv.slice(1);
  fetch(url).then(async (r) => {
    if (!r.ok) throw new Error(`${url}: HTTP ${r.status}`);
    require("fs").writeFileSync(out, Buffer.from(await r.arrayBuffer()));
  }).catch((e) => { console.error(String(e)); process.exit(1); });
' "$URL" "$WORK/pnpm.tgz"
echo "$SHA  $WORK/pnpm.tgz" | sha256sum -c - >/dev/null
npm install --global --prefix "$WORK/tools" --no-audit --no-fund "$WORK/pnpm.tgz" >/dev/null

# The audit reads the lock alone; the UI's sources are not needed.
mkdir "$WORK/ui"
cp "$UI/pnpm-lock.yaml" "$UI/pnpm-workspace.yaml" "$WORK/ui/"
cd "$WORK/ui"
echo "pnpm $("$WORK/tools/bin/pnpm" --version): auditing docker/prometheus-build/ui/pnpm-lock.yaml"
"$WORK/tools/bin/pnpm" audit --audit-level=high
