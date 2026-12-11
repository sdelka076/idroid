#!/bin/sh
# Builds the guest audio driver (guest/audio: a CoreAudio server plug-in, arm64e, iOS SDK)
# into build/guest-audio/iDroidAudio.driver, the bundle as it goes into the root's
# /Library/Audio/Plug-Ins/HAL (scripts/install-audio.sh puts it there).
set -e
cd "$(dirname "$0")/.."
O=build/guest-audio/iDroidAudio.driver
rm -rf "$O" && mkdir -p "$O"
# The iPhoneOS SDK has CoreAudio's types and none of its server interface: AudioServerPlugIn.h
# (the public interface a HAL plug-in implements) and the property constants beside it are only
# in the macOS SDK's CoreAudio.framework -- on the same machine, in the same Xcode. Header
# search takes that framework's headers; linking still takes the iPhoneOS CoreAudio, so nothing
# of the Mac's gets into the driver.
SDK_IOS=$(xcrun --sdk iphoneos --show-sdk-path)
SDK_MAC=$(xcrun --sdk macosx --show-sdk-path)
EXTRA=
if [ ! -f "$SDK_IOS/System/Library/Frameworks/CoreAudio.framework/Headers/AudioServerPlugIn.h" ]; then
  if [ -f "$SDK_MAC/System/Library/Frameworks/CoreAudio.framework/Headers/AudioServerPlugIn.h" ]; then
    EXTRA="-iframework $SDK_MAC/System/Library/Frameworks"
    echo "build-audio.sh: AudioServerPlugIn.h from the macOS SDK ($SDK_MAC)"
  else
    echo "build-audio.sh: no SDK here has AudioServerPlugIn.h: no speaker driver" >&2
    exit 1
  fi
fi
# shellcheck disable=SC2086
xcrun -sdk iphoneos clang -arch arm64e -miphoneos-version-min=18.0 -O1 -g -Wall -Wno-unused-parameter -bundle \
  $EXTRA -framework CoreFoundation -framework CoreAudio guest/audio/idroid_audio.c -o "$O/iDroidAudio"
rm -rf "$O/iDroidAudio.dSYM"
# dyld loads nothing unsigned; any signature does (ad hoc, in the binary).
codesign -f -s - "$O/iDroidAudio" 2>/dev/null
cp guest/audio/Info.plist "$O/Info.plist"
ls -l "$O"
