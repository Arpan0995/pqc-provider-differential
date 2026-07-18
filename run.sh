#!/usr/bin/env bash
# Runs the differential harness on a CLEAN (unshaded) classpath.
#
# The shaded uber-jar must NOT be used for provider tests: repackaging the
# signed BouncyCastle jar breaks its JCE provider registration, which silently
# turns real cross-provider results into spurious failures. This script builds
# the classpath from the compiled classes plus the original signed dependency
# jars, which is the only correct way to run.
set -euo pipefail
cd "$(dirname "$0")"

mvn -q -B package

BC=$(find ~/.m2/repository/org/bouncycastle -name 'bcprov-jdk18on-*.jar' | head -1)
GSON=$(find ~/.m2/repository/com/google/code/gson -name 'gson-*.jar' | head -1)
CP="target/classes:${BC}:${GSON}"

java -cp "$CP" org.pqcdiff.Harness "${1:-all}" "${2:-results}"
