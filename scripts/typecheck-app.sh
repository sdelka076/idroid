#!/bin/sh
# Type-checks the app's Java against an android.jar, without the Android SDK's build tools:
# javac needs the platform classes and the generated R, and nothing else. It is what the
# workflow's "javac (type-check the app)" step runs, and what a machine without the SDK can
# run to find a compile error before a 20-minute build does.
#
#   scripts/typecheck-app.sh [ANDROID_JAR]
#
# R is generated here from app/res (aapt2 makes the real one when the APK is built).
set -e
cd "$(dirname "$0")/.."
if [ -n "$1" ]; then
    JAR="$1"
else
    JAR=
    for p in "${ANDROID_HOME:-}" "${ANDROID_SDK_ROOT:-}" "$HOME/dev/env/android-sdk" \
             /usr/local/lib/android/sdk /opt/android-sdk /opt/android-sdk-linux; do
        if [ -n "$p" ] && [ -f "$p/platforms/android-36/android.jar" ]; then
            JAR="$p/platforms/android-36/android.jar"
            break
        fi
    done
    [ -n "$JAR" ] || JAR=$(ls -d /usr/local/lib/android/sdk/platforms/*/android.jar \
        "${ANDROID_HOME:-/x}"/platforms/*/android.jar 2>/dev/null | sort -V | tail -1)
fi
if [ -z "$JAR" ] || [ ! -f "$JAR" ]; then
    echo "typecheck-app.sh: no android.jar found; pass one as the first argument" >&2
    echo "typecheck-app.sh: (or set ANDROID_HOME to an Android SDK)" >&2
    exit 2
fi
OUT=build/typecheck
rm -rf "$OUT" && mkdir -p "$OUT/src/dev/idroid/panel"
python3 - "$OUT/src/dev/idroid/panel/R.java" <<'PY'
import os, re, sys, xml.etree.ElementTree as ET
res = 'app/res'
found = {'string': set(), 'drawable': set(), 'mipmap': set(), 'color': set(), 'style': set()}
for d in os.listdir(res):
    p = os.path.join(res, d)
    if not os.path.isdir(p):
        continue
    for f in os.listdir(p):
        if d.startswith('values'):
            if not f.endswith('.xml'):
                continue
            for el in ET.parse(os.path.join(p, f)).getroot():
                name = el.get('name')
                if not name:
                    continue
                if el.tag in ('string', 'string-array', 'integer-array', 'array', 'plurals'):
                    found['string'].add(name)
                elif el.tag in ('color', 'dimen', 'integer', 'bool'):
                    found['color'].add(name)
                elif el.tag == 'style':
                    found['style'].add(name)
        else:
            kind = 'mipmap' if d.startswith('mipmap') else 'drawable'
            for f in os.listdir(p):
                found[kind].add(f.split('.')[0])
with open(sys.argv[1], 'w') as w:
    w.write('package dev.idroid.panel;\npublic final class R {\n')
    for kind, names in found.items():
        w.write('  public static final class %s {\n' % kind)
        for i, n in enumerate(sorted(names)):
            w.write('    public static final int %s = %d;\n' % (re.sub(r'\W', '_', n), i + 1))
        w.write('  }\n')
    w.write('}\n')
PY
# The same javac invocation as scripts/build-apk.sh: the platform jar on the class path, and
# java.lang and the rest from the JDK itself (--release 8). Putting android.jar on the boot
# class path instead would hide the JDK's own classes -- a lambda would fail to compile,
# because the stubs in android.jar have no LambdaMetafactory.
if javac -help 2>&1 | grep -q -- '--release'; then
    javac -encoding UTF-8 -nowarn --release 8 -Xlint:-options -cp "$JAR" \
      -d "$OUT" $(find app/src -name '*.java') "$OUT/src/dev/idroid/panel/R.java"
else
    # javac before 9 (no --release): the boot class path is the only way to target 8.
    javac -encoding UTF-8 -nowarn -source 8 -target 8 -bootclasspath "$JAR" -cp "$JAR" \
      -d "$OUT" $(find app/src -name '*.java') "$OUT/src/dev/idroid/panel/R.java"
fi
echo "typecheck-app.sh: the app's Java compiles"
