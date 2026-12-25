#!/usr/bin/env bash
set -eu

ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
OUTPUT="${TMPDIR:-/tmp}/sync-kit-native-sharing"

. "$ROOT/scripts/use-java-17.sh"

mkdir -p "$OUTPUT"
javac -d "$OUTPUT" "$ROOT/native/java/SharingFixtureVerifier.java"
java -cp "$OUTPUT" SharingFixtureVerifier \
  "$ROOT/fixtures/sharing-v1/webcrypto-owner-viewer.json"

# Kotlin parity: SharingFixtureTest reads the same fixture from test resources.
(cd "$ROOT/android" && ./gradlew :synckit:test --quiet)
