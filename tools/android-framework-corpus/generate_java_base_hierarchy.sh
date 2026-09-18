#!/bin/sh
# Generates the java.base hierarchy consumed by MosaicAndroid assignability checks.
#
# Android apps are built against the Java core library as much as against the Android
# framework, so java.lang/java.util/java.io relations have to be available to the same
# class-relation lookup. The local JDK's src.zip is the authoritative public-API source;
# only extends/implements declarations are read.
#
# usage: generate_java_base_hierarchy.sh [output-header]
set -e
here=$(cd "$(dirname "$0")" && pwd)
toolchain_root=$(cd "$here/../.." && pwd)
cache="$toolchain_root/.cache/java-base-src"
output="${1:-/Users/marcofranchi/MosaicAndroid/src/execution/lookup/JavaBaseHierarchy.generated.h}"

java_home=${JAVA_HOME:-$(/usr/libexec/java_home -v 17 2>/dev/null || true)}
if [ -z "$java_home" ] || [ ! -f "$java_home/lib/src.zip" ]; then
    echo "generate_java_base_hierarchy: no JDK src.zip found (set JAVA_HOME to a JDK 17+)" >&2
    exit 1
fi

if [ ! -d "$cache/java.base" ]; then
    mkdir -p "$cache"
    echo "extracting java.base sources from $java_home/lib/src.zip"
    unzip -q -o "$java_home/lib/src.zip" 'java.base/*' -d "$cache"
fi

python3 "$here/generate_framework_hierarchy.py" \
    --java-root "$cache/java.base" \
    --output "$output" \
    --namespace generated_java_base_hierarchy
