package dev.idroid.panel;

import android.content.Context;
import android.content.pm.ApplicationInfo;
import android.content.pm.PackageManager;
import android.os.Build;
import android.util.Log;

import java.io.File;
import java.security.MessageDigest;
import java.security.cert.Certificate;
import java.security.cert.X509Certificate;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;

/**
 * What this APK carries, and what it is signed with — in the app, because it is what a user
 * needs to know before installing it: a build made on Linux has no iOS sound driver and no
 * IPA installer (both are compiled with Xcode). The GPU path has two halves and they are not
 * built alike: the host (gpu/host, an NDK build: any machine makes it) and iOS's Metal bundle
 * (Xcode only). The manifest carries a flag for each (scripts/build-apk.sh writes them from
 * what the build produced) and this reads them; the guide used to say none of this.
 *
 * <p>The signing certificate is here for the same reason: if two builds have different
 * certificates, Android refuses to update over the old app and the only way on is to
 * uninstall it — which takes the downloaded firmware and the installed root with it. The
 * build script signs every build with signing/idroid-release.p12; this shows which
 * certificate an APK actually has, so that "will this install over my firmware?" is
 * answerable before the install, not after it.
 */
final class Components {
    private static final String TAG = "iDroid";

    /** One part of the APK: what it is, whether it is here, and what its absence means. */
    static final class Part {
        final String name;      // "GPU"
        final boolean present;
        final String detail;    // what is missing and why, when it is not here

        Part(String name, boolean present, String detail) {
            this.name = name;
            this.present = present;
            this.detail = detail;
        }
    }

    private Components() { }

    /** What is in this package, in the order the guide's device page shows it. */
    static List<Part> parts(Context c) {
        List<Part> out = new ArrayList<>();
        File libs = new File(c.getApplicationInfo().nativeLibraryDir);
        boolean kernel = new File(libs, "libikernel.so").isFile();
        out.add(new Part("ikernel", kernel, "the emulation itself"));
        boolean fwprep = new File(libs, "libfwprep.so").isFile();
        out.add(new Part("fwprep", fwprep, "the firmware cannot be prepared without it"));
        boolean gpuHost = flag(c, "dev.idroid.has.gpu-host")
                || new File(libs, "libgpuhost.so").isFile();
        boolean gpu = flag(c, "dev.idroid.has.gpu");
        out.add(new Part("GPU host", gpuHost,
                "drawn on the CPU: the package has no gpu-host (scripts/build-gpu.sh lib host)"));
        out.add(new Part("Metal bundle", gpu,
                gpuHost
                        ? "the host is here but iOS has no Metal driver to give it: the bundle is "
                          + "compiled with Xcode (scripts/build-gpu.sh bundle)"
                        : "no Metal driver for iOS (Xcode builds it)"));
        boolean audio = flag(c, "dev.idroid.has.audio");
        out.add(new Part("audio", audio, "no sound: the iOS driver needs Xcode (scripts/build-audio.sh)"));
        boolean installer = flag(c, "dev.idroid.has.installer");
        out.add(new Part("IPA installer", installer, "no IPA files: the daemon needs Xcode (scripts/build-installer.sh)"));
        return out;
    }

    /**
     * Which build this is, as `scripts/build-apk.sh` writes it into the package
     * (`assets/build.txt`): the commit the APK was built from. An install that was not replaced
     * looks exactly like one that was, and that difference decides whether a report describes the
     * code it claims to -- a boot was read as a build's when the APK had finished 86 seconds
     * after it started, so the report was of the previous build's code.
     */
    static String build(Context c) {
        try (java.io.InputStream in = c.getAssets().open("build.txt");
             java.io.BufferedReader r = new java.io.BufferedReader(
                     new java.io.InputStreamReader(in, "UTF-8"))) {
            String line = r.readLine();
            return line == null || line.trim().isEmpty() ? "unknown" : line.trim();
        } catch (java.io.IOException e) {
            // A package from before build.txt: nothing to say, and nothing that breaks.
            return "unknown";
        }
    }

    /** The certificate an APK is signed with: what decides whether it installs over another. */
    static final class Signature {
        final String sha256;   // uppercase hex, as apksigner prints it
        final String subject;
        final String serial;
        final String until;

        Signature(String sha256, String subject, String serial, String until) {
            this.sha256 = sha256;
            this.subject = subject;
            this.serial = serial;
            this.until = until;
        }
    }

    /** This package's own signing certificate, or null where the platform will not say. */
    static Signature signature(Context c) {
        try {
            android.content.pm.Signature[] signatures = Build.VERSION.SDK_INT >= 28
                    ? info(c, PackageManager.GET_SIGNING_CERTIFICATES).signingInfo.getApkContentsSigners()
                    : info(c, PackageManager.GET_SIGNATURES).signatures;
            if (signatures == null || signatures.length == 0) return null;
            Certificate cert = java.security.cert.CertificateFactory.getInstance("X.509")
                    .generateCertificate(new java.io.ByteArrayInputStream(signatures[0].toByteArray()));
            if (!(cert instanceof X509Certificate)) return null;
            X509Certificate x = (X509Certificate) cert;
            MessageDigest md = MessageDigest.getInstance("SHA-256");
            return new Signature(hex(md.digest(x.getEncoded())), x.getSubjectX500Principal().getName(),
                    x.getSerialNumber().toString(16), x.getNotAfter().toString());
        } catch (Exception e) {  // GeneralSecurityException, NameNotFoundException: either way, unknown
            Log.w(TAG, "cannot read the package's certificate", e);
            return null;
        }
    }

    @SuppressWarnings("deprecation")  // GET_SIGNATURES is what Android 8 (minSdk 26) has
    private static android.content.pm.PackageInfo info(Context c, int flags) throws PackageManager.NameNotFoundException {
        return c.getPackageManager().getPackageInfo(c.getPackageName(), flags);
    }

    private static boolean flag(Context c, String name) {
        try {
            ApplicationInfo info = c.getPackageManager().getApplicationInfo(c.getPackageName(), PackageManager.GET_META_DATA);
            return info.metaData != null && info.metaData.getBoolean(name, false);
        } catch (PackageManager.NameNotFoundException e) {
            return false;
        }
    }

    /** The certificate in short lines, for the device page and a bug report. */
    static String describe(Context c) {
        Signature s = signature(c);
        if (s == null) return "?";
        return s.sha256.substring(0, 16).toLowerCase(Locale.ROOT) + "… (" + s.subject + ")";
    }

    static String hex(byte[] b) {
        StringBuilder s = new StringBuilder(b.length * 2);
        for (byte x : b) s.append(String.format(Locale.ROOT, "%02X", x));
        return s.toString();
    }
}
