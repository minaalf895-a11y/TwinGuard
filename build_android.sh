#!/bin/bash
# Usage: ANDROID_JAR=/path/to/android-34/android.jar tools/build_android.sh
: "${KS_PASS:?set KS_PASS to your keystore password}"; export KS_PASS
set -e; cd "$(dirname "$0")/../android"; unset JAVA_TOOL_OPTIONS
B=/tmp/tgb; rm -rf $B; mkdir -p $B/gen $B/cls
aapt package -f -m -M AndroidManifest.xml -S res -A assets -I "$ANDROID_JAR" -J $B/gen -F $B/u.apk
javac -Xlint:-options -encoding UTF-8 -source 8 -target 8 -bootclasspath "$ANDROID_JAR" -d $B/cls $(find src $B/gen -name '*.java')
dalvik-exchange --dex --min-sdk-version=26 --output=$B/classes.dex $B/cls
(cd $B && aapt add u.apk classes.dex >/dev/null)
zipalign -f 4 $B/u.apk $B/a.apk
[ -f twinguard.keystore ] || keytool -genkeypair -keystore twinguard.keystore -storepass "$KS_PASS" -alias twinguard -keyalg RSA -keysize 3072 -validity 10950 -dname "CN=TwinGuard" 2>/dev/null
apksigner sign --ks twinguard.keystore --ks-pass env:KS_PASS --min-sdk-version 26 --out ../dist/TwinGuard.apk $B/a.apk
apksigner verify -v --min-sdk-version 26 ../dist/TwinGuard.apk | head -4; rm -f ../dist/*.idsig
