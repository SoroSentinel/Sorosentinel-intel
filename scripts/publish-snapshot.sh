#!/bin/sh
# Publishes the newest signed snapshot from the worker's -snapshot-dir to the
# snapshot release, following docs/runbooks/snapshot-publishing.md §2:
#
#   1. take snapshot-<network>-latest.json from SNAPSHOT_DIR
#   2. verify it against the pinned public key; never upload unverified bytes
#   3. compare its version with the live asset; upload only if higher
#   4. run from a systemd timer or cron on the host, never from CI
#
# Usage: scripts/publish-snapshot.sh
# Env (all required unless a default is shown):
#   SNAPSHOT_DIR          the worker's -snapshot-dir
#   SNAPSHOT_PUBLIC_KEY   pinned public key, 64 hex characters
#   GH_TOKEN              token with contents:write on REPO
#   NETWORK=public        which network's file to publish
#   REPO=SoroSentinel/Sorosentinel-intel
#   TAG=snapshot          release that holds snapshot-<network>-latest.json
#   KEY_ID                when set, also require this key_id in the header
#   SNAPSHOT_VERIFY       verifier command (default: go run ./cmd/snapshot-verify,
#                         run from this checkout; set a built binary on hosts without Go)
set -eu

die() {
	echo "publish-snapshot: $*" >&2
	exit 1
}

[ -n "${SNAPSHOT_DIR:-}" ] || die "set SNAPSHOT_DIR to the worker's -snapshot-dir"
[ -n "${SNAPSHOT_PUBLIC_KEY:-}" ] || die "set SNAPSHOT_PUBLIC_KEY to the pinned 64-hex public key"
[ -n "${GH_TOKEN:-}" ] || die "set GH_TOKEN (contents:write on \$REPO)"
[ -z "${CI:-}" ] || die "refusing to run in CI; the signing host runs this, never a workflow"

REPO="${REPO:-SoroSentinel/Sorosentinel-intel}"
NETWORK="${NETWORK:-public}"
TAG="${TAG:-snapshot}"
KEY_ID="${KEY_ID:-}"
SNAPSHOT_VERIFY="${SNAPSHOT_VERIFY:-go run ./cmd/snapshot-verify}"
ASSET="snapshot-${NETWORK}-latest.json"
local_file="$SNAPSHOT_DIR/$ASSET"

[ -f "$local_file" ] || die "$local_file not found"

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

# Prints "network=<n> version=<v> key_id=<id>" on success; dies otherwise.
verify() {
	if [ -n "$KEY_ID" ]; then
		out=$($SNAPSHOT_VERIFY -file "$1" -public-key "$SNAPSHOT_PUBLIC_KEY" -key-id "$KEY_ID" 2>&1) ||
			die "verification failed for $1: $out (never publish unverified bytes)"
	else
		out=$($SNAPSHOT_VERIFY -file "$1" -public-key "$SNAPSHOT_PUBLIC_KEY" 2>&1) ||
			die "verification failed for $1: $out (never publish unverified bytes)"
	fi
	echo "$out"
}

version_of() {
	v=$(printf '%s\n' "$1" | sed -n 's/^network=[a-z]* version=\([0-9][0-9]*\) key_id=.*$/\1/p')
	[ -n "$v" ] || die "could not read version from verifier output: $1"
	echo "$v"
}

new_out=$(verify "$local_file")
new_version=$(version_of "$new_out")

live_url="https://github.com/${REPO}/releases/download/${TAG}/${ASSET}"
live_version=0
if curl -fsSL --max-time 60 --retry 2 -o "$work/live.json" "$live_url"; then
	# A live asset that fails verification is still compared by version: the
	# fix is to publish a newer verified file, not to stop.
	if live_out=$($SNAPSHOT_VERIFY -file "$work/live.json" -public-key "$SNAPSHOT_PUBLIC_KEY" 2>&1); then
		live_version=$(version_of "$live_out")
	else
		echo "publish-snapshot: warning: live asset did not verify ($live_out); treating its version as 0" >&2
	fi
else
	echo "publish-snapshot: no live asset at $live_url yet; treating its version as 0" >&2
fi

if [ "$new_version" -le "$live_version" ]; then
	echo "publish-snapshot: nothing to do (local $new_version <= live $live_version)"
	exit 0
fi

cp "$local_file" "$work/$ASSET"

if ! gh release view "$TAG" --repo "$REPO" >/dev/null 2>&1; then
	gh release create "$TAG" --repo "$REPO" \
		--title "Signed snapshot" \
		--notes "Signed snapshot for Guard. Verify with cmd/snapshot-verify; see docs/runbooks/snapshot-publishing.md."
fi

gh release upload "$TAG" "$work/$ASSET" --repo "$REPO" --clobber
echo "publish-snapshot: published $ASSET version $new_version (was $live_version)"
