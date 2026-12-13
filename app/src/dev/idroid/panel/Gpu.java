package dev.idroid.panel;

import android.content.Context;
import android.hardware.display.DisplayManager;
import android.util.Log;
import android.view.Display;

import java.io.File;
import java.io.FileOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.io.RandomAccessFile;
import java.util.ArrayList;
import java.util.Collections;
import java.util.Enumeration;
import java.util.List;
import java.util.zip.ZipEntry;
import java.util.zip.ZipFile;

/**
 * Hardware rendering (gpu/README.md): the GPU's host, a process of this app beside iOS's.
 * The package carries it as three native libraries, the one place an app may execute a
 * file from: libgpuhost.so (gpu-host), libreims_vgpu.so (the library it holds the device
 * of) and libreims_vgpu_compile.so (the library's shader compile helper). iOS's side, the
 * Metal bundle, is among the package's assets and goes into the root at every boot, so
 * the two ends are always of one build.
 */
final class Gpu {
    private static final String TAG = "iDroid";
    /** The host's socket, in the abstract namespace: this app's processes alone may connect. */
    private static final String SOCKET = "@dev.idroid.panel.gpu";
    private static final String BUNDLE = "assets/gpu/reims-graphics.bundle/";
    static final String[] PROGRAMS = {"libgpuhost.so", "libreims_vgpu_compile.so", "libidroidrelay.so"};

    private Gpu() { }

    /**
     * Starts the host and returns ikernel's options for a boot that draws with it; none
     * where there is no host to start (a package built without it, a file `no-gpu` beside
     * the root, a GPU the library does not take): iOS then draws on the CPU.
     */
    static List<String> start(Context c, File home) {
        String libs = c.getApplicationInfo().nativeLibraryDir;
        File host = new File(libs, "libgpuhost.so");
        if (!host.exists()) {
            PanelView.console.note("no gpu-host in this build: iOS draws on the CPU");
            return Collections.emptyList();
        }
        if (new File(home, "no-gpu").exists()) {
            PanelView.console.note("files/no-gpu is here: iOS draws on the CPU");
            return Collections.emptyList();
        }
        // The host's two halves travel together: the bundle is what iOS loads, and a host no
        // driver reaches would be a process on the battery for nothing. A package made on
        // Linux carries the host and not the bundle (Xcode builds that one).
        if (!hasBundle(c)) {
            PanelView.console.note("the package has gpu-host but no iOS Metal bundle: the CPU draws");
            return Collections.emptyList();
        }
        File dir = new File(home, "gpu"), log = new File(home, "gpu-host.log");
        new File(dir, "tmp").mkdirs();
        try {
            installBundle(c, new File(home, "root/System/Library/Extensions/reims-graphics.bundle"));
            log.delete();
            // The frames go to this app's window through the relay the package carries for a
            // host of another user (the development boot's): for this one it only connects.
            // For debugging, a file gpu-host.args beside the root, one argument a line: the
            // host's options in place of -v (--trace: a line for each command buffer).
            List<String> cmd = new ArrayList<>();
            cmd.add(host.getPath());
            List<String> flags = Kernel.lines(new File(home, "gpu-host.args"));
            if (flags.isEmpty()) cmd.add("-v"); else cmd.addAll(flags);
            Collections.addAll(cmd, "--display", libs + "/libidroidrelay.so", SOCKET);
            ProcessBuilder b = new ProcessBuilder(cmd)
                    .directory(dir)
                    .redirectErrorStream(true)
                    .redirectOutput(log);
            // The library keeps its caches (compiled pipelines) under HOME.
            b.environment().put("HOME", dir.getPath());
            b.environment().put("TMPDIR", new File(dir, "tmp").getPath());
            Process p = b.start();
            // It listens once it has its device: a moment where there is one.
            for (int i = 0; i < 150 && p.isAlive(); i++) {
                if (says(log, "listening on")) {
                    Log.i(TAG, "the GPU's host is up");
                    PanelView.console.note("gpu-host is up: iOS draws on this GPU");
                    // The host is up, but its display relay may still be the thing that is not:
                    // the 13:16 boot has four swaps handed over and the host answering "no" to
                    // every one, with the reason written to this file and nowhere else. The file
                    // is in the app's private directory, which a phone with no debugger cannot
                    // open, so what it said is copied into the console a line at a time.
                    new Thread(() -> {
                        long said = 0;
                        try {
                            while (true) {
                                Thread.sleep(2000);
                                try (java.io.RandomAccessFile r = new java.io.RandomAccessFile(log, "r")) {
                                    if (r.length() <= said) continue;
                                    r.seek(said);
                                    for (String line = r.readLine(); line != null; line = r.readLine())
                                        if (!line.trim().isEmpty()) PanelView.console.note("gpu-host: " + line.trim());
                                    said = r.getFilePointer();
                                }
                            }
                        } catch (Throwable end) {
                            // The host is gone: what it said is in the log already.
                        }
                    }, "gpu-host-log").start();
                    return options(c);
                }
                Thread.sleep(100);
            }
            p.destroy();
            Log.w(TAG, "the GPU's host did not start (files/gpu-host.log): drawing on the CPU");
            PanelView.console.note("gpu-host did not start (files/gpu-host.log): drawing on the CPU");
            // The whole log, not the last four lines: the reason the host gives up is its first
            // line and everything after it, and a screen the user can copy is the only copy of
            // this file that reaches anyone -- it lives in the app's private directory, which a
            // phone with no root and no debugger cannot open.
            sayAll(log);
        } catch (IOException | InterruptedException e) {
            Log.w(TAG, "no GPU's host: drawing on the CPU", e);
            PanelView.console.note("gpu-host did not start: " + e);
        }
        return Collections.emptyList();
    }

    /** NO_HOST: no host in the package. NO_BUNDLE: a host, but no Metal driver for iOS. */
    enum Probe { YES, NO_HOST, NO_BUNDLE, REFUSED }

    /**
     * Can this device's GPU draw for iOS? The host is started as a boot starts it (without
     * the display, on a socket of its own) and asked nothing: it listens once the library
     * has taken the device. A few seconds; not on the main thread.
     */
    static Probe probe(Context c) {
        File host = new File(c.getApplicationInfo().nativeLibraryDir, "libgpuhost.so");
        if (!host.exists()) return Probe.NO_HOST;
        if (!hasBundle(c)) return Probe.NO_BUNDLE;
        File dir = new File(Kernel.home(c), "gpu"), log = new File(Kernel.home(c), "gpu-probe.log");
        new File(dir, "tmp").mkdirs();
        log.delete();
        Process p = null;
        try {
            ProcessBuilder b = new ProcessBuilder(host.getPath(), "-v", SOCKET + "-probe")
                    .directory(dir)
                    .redirectErrorStream(true)
                    .redirectOutput(log);
            b.environment().put("HOME", dir.getPath());
            b.environment().put("TMPDIR", new File(dir, "tmp").getPath());
            p = b.start();
            for (int i = 0; i < 150 && p.isAlive(); i++) {
                if (says(log, "listening on")) return Probe.YES;
                Thread.sleep(100);
            }
            Log.w(TAG, "the GPU's host did not start (files/gpu-probe.log)");
            // Said into the console as well, which is the copy a user can send: the probe's log
            // sits in the app's private directory and explains, in the host's own words, which
            // of its first checks refused this phone's GPU.
            sayAll(log);
            return says(log, "listening on") ? Probe.YES : Probe.REFUSED;
        } catch (IOException | InterruptedException e) {
            Log.w(TAG, "the GPU's host did not start", e);
            return Probe.REFUSED;
        } finally {
            if (p != null) p.destroy();
        }
    }

    /** What scripts/boot-gpu.sh gives ikernel, and why, is said there. */
    private static List<String> options(Context c) {
        List<String> o = new ArrayList<>();
        Collections.addAll(o, "--gpu", SOCKET, "--gpu-not", "cameracaptured",
                "--guest-env", "CA_DISABLE_PRECOMPILED_PIPELINES=1",
                "--guest-env", "CA_DISABLE_COMPRESSED_CG_IMAGES=1",
                "--guest-env", "RB_DISABLE_GPU=1",
                "--guest-env", "CA_DISABLE_COMPUTE_BLUR=1");
        // iOS draws as often as this screen refreshes at its fastest.
        float fastest = 0;
        Display d = c.getSystemService(DisplayManager.class).getDisplay(Display.DEFAULT_DISPLAY);
        if (d != null) for (Display.Mode m : d.getSupportedModes()) fastest = Math.max(fastest, m.getRefreshRate());
        if (Math.round(fastest) > 60) Collections.addAll(o, "--refresh", String.valueOf(Math.round(fastest)));
        return o;
    }

    /** Does the package carry iOS's Metal bundle (assets/gpu, Xcode builds it)? */
    private static boolean hasBundle(Context c) {
        try (ZipFile apk = new ZipFile(c.getApplicationInfo().sourceDir)) {
            for (Enumeration<? extends ZipEntry> all = apk.entries(); all.hasMoreElements(); ) {
                String name = all.nextElement().getName();
                if (name.startsWith(BUNDLE) && name.endsWith("/reims-graphics"))
                    return true;
            }
        } catch (IOException e) {
            Log.w(TAG, "cannot read the package's assets", e);
        }
        return false;
    }

    /**
     * The host's own last few lines into the console: the host says what it could not do (the
     * library refusing the device, the display's relay, a missing library) and a user reading a
     * screen has no files/gpu-host.log to open.
     */
    /** Every line the host wrote, each as its own line of the console. */
    private static void sayAll(File log) {
        try (java.io.BufferedReader r = new java.io.BufferedReader(
                new java.io.InputStreamReader(new java.io.FileInputStream(log), "UTF-8"))) {
            for (String line = r.readLine(); line != null; line = r.readLine())
                if (!line.trim().isEmpty()) PanelView.console.note("gpu-host: " + line.trim());
        } catch (IOException | SecurityException e) {
            // No log to read: the console already says the host did not start.
        }
    }

    private static void noteWhy(File log) {
        try (RandomAccessFile r = new RandomAccessFile(log, "r")) {
            byte[] b = new byte[(int) Math.min(r.length(), 4096)];
            long from = r.length() - b.length;
            r.seek(from);
            r.readFully(b);
            // The last four lines, which is where a host that stops says why.
            String[] lines = new String(b, "UTF-8").split("\n");
            java.util.List<String> said = new java.util.ArrayList<>();
            for (int i = lines.length - 1; i >= 0 && said.size() < 4; i--)
                if (!lines[i].trim().isEmpty()) said.add(lines[i].trim());
            for (int i = said.size() - 1; i >= 0; i--) PanelView.console.note("gpu-host: " + said.get(i));
        } catch (IOException | SecurityException e) {
            // No log to read: the console already says the host did not start.
        }
    }

    /** The bundle's files out of the package into `to`, where they differ. */
    private static void installBundle(Context c, File to) throws IOException {
        try (ZipFile apk = new ZipFile(c.getApplicationInfo().sourceDir)) {
            for (Enumeration<? extends ZipEntry> all = apk.entries(); all.hasMoreElements(); ) {
                ZipEntry e = all.nextElement();
                if (e.isDirectory() || !e.getName().startsWith(BUNDLE)) continue;
                File f = new File(to, e.getName().substring(BUNDLE.length()));
                if (!f.getCanonicalPath().startsWith(to.getCanonicalPath() + File.separator)) continue;
                f.getParentFile().mkdirs();
                try (InputStream in = apk.getInputStream(e)) {
                    byte[] bytes = readAll(in);
                    if (f.exists() && f.length() == bytes.length && java.util.Arrays.equals(bytes, readAll(f))) continue;
                    // A new file, not the old one written over: a process that has it mapped keeps its own.
                    File fresh = new File(f.getPath() + ".new");
                    try (OutputStream out = new FileOutputStream(fresh)) {
                        out.write(bytes);
                    }
                    if (!fresh.renameTo(f)) throw new IOException("cannot put " + f + " in place");
                }
            }
        }
    }

    private static byte[] readAll(InputStream in) throws IOException {
        java.io.ByteArrayOutputStream all = new java.io.ByteArrayOutputStream();
        byte[] buf = new byte[65536];
        for (int n; (n = in.read(buf)) > 0; ) all.write(buf, 0, n);
        return all.toByteArray();
    }

    private static byte[] readAll(File f) throws IOException {
        try (InputStream in = new java.io.FileInputStream(f)) {
            return readAll(in);
        }
    }

    private static boolean says(File log, String what) {
        try (RandomAccessFile r = new RandomAccessFile(log, "r")) {
            byte[] b = new byte[(int) Math.min(r.length(), 65536)];
            r.readFully(b);
            return new String(b, java.nio.charset.StandardCharsets.ISO_8859_1).contains(what);
        } catch (IOException e) {
            return false;
        }
    }
}
