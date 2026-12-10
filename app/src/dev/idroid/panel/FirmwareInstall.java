package dev.idroid.panel;

import android.content.Context;
import android.os.Build;
import android.util.Log;

import java.io.BufferedReader;
import java.io.File;
import java.io.FileWriter;
import java.io.IOException;
import java.io.InputStreamReader;
import java.io.PrintWriter;
import java.io.StringWriter;
import java.util.Locale;

/**
 * The downloaded firmware made into the root iOS boots: libfwprep.so (tools/fwprep, a
 * program named as a library like ikernel) decrypts the two images as it reads them,
 * unpacks them, prepares the shared cache, writes the IOKit registry and makes the Data
 * volume, in files/root.new; that becomes files/root when it is all there. An install
 * that stops part way starts over (in a new fwprep process; what was downloaded stays).
 * Run by DownloadService after the download.
 *
 * <p>fwprep's stdout is the only account of how far it is (tools/fwprep/progress.go), and
 * InstallProgress reads it. What the process and the steps do beside those lines goes to
 * files/install.log — under a megabyte an attempt, one line per event and one per 30 s: the
 * device and its free memory, the sources, the pid, the last progress, how long nothing has
 * moved, the exit status and the error. That log is what says why an install on a phone
 * nobody can attach to stopped.
 */
final class FirmwareInstall {
    private static final String TAG = "iDroid";
    /** fwprep's reason, as its last `error` line has it (read from the install's thread). */
    private static final int LOG_BYTES = 64 * 1024;
    /** How often the install's own state is written to files/install.log. */
    private static final long LOG_EVERY_NANOS = 30_000_000_000L;

    static final String[] STEPS = InstallProgress.STEPS;
    static final long TOTAL = InstallProgress.TOTAL;

    enum Phase { IDLE, RUNNING, DONE, FAILED }

    /** What the guide and the notification show: the model, and this attempt's facts. */
    static final class Status {
        volatile Phase phase = Phase.IDLE;
        volatile int step = -1;      // index in STEPS
        volatile long done;          // bytes, of TOTAL
        volatile double rate;        // bytes a second, smoothed
        volatile String error;
        // The attempt, for the guide: the process, what it wrote, and how long it has been quiet.
        volatile int pid = -1;
        volatile long files;
        volatile long stepBytes, stepTotal;
        volatile long idle = -1;     // seconds, as fwprep's heartbeat says
        volatile long lastLine;
        volatile long startedAt;
        volatile long freeBefore, freeAfter;
    }

    static final Status status = new Status();

    private final Context context;
    private volatile Process process;
    private volatile boolean stopped;
    private final InstallProgress model = new InstallProgress();
    private File log;

    FirmwareInstall(Context c) {
        context = c.getApplicationContext();
    }

    static File staging(Context c) {
        return new File(Kernel.home(c), "root.new");
    }

    /** Discards an interrupted staging tree before a missing firmware download is retried. */
    static boolean discardStaging(Context c) {
        return deleteTree(staging(c));
    }

    /** The step under way, as its name in fwprep's terms, or null. */
    static String stepName() {
        int s = status.step;
        return s >= 0 && s < STEPS.length ? STEPS[s] : null;
    }

    void stop() {
        stopped = true;
        Process p = process;
        if (p != null) p.destroy();
    }

    /** Runs the install to its end; returns whether the root is in place. */
    boolean run() {
        model.start();
        publish();
        status.error = null;
        status.pid = -1;
        status.startedAt = System.nanoTime();
        status.freeBefore = Setup.freeStorage(context);
        File home = Kernel.home(context), root = new File(home, "root"), staging = staging(context);
        String libs = context.getApplicationInfo().nativeLibraryDir;
        String fwprep = libs + "/libfwprep.so";
        log = new File(home, "install.log");
        try (PrintWriter out = new PrintWriter(new FileWriter(log, false))) {
            out.println("iDroid " + androidVersion() + " " + Build.MANUFACTURER + " " + Build.MODEL
                    + " (" + Build.DEVICE + "), " + abi());
            out.println("start " + stamp() + " free=" + status.freeBefore
                    + " storage=" + Setup.freeStorage(context) + " mem=" + Setup.totalMemory(context)
                    + " avail=" + availableMemory());
            out.flush();
            if (!new File(fwprep).isFile())
                throw new IOException("libfwprep.so is missing from the app (this APK cannot install)");
            for (String m : FirmwareDownload.MEMBERS)
                out.println("source " + FirmwareDownload.file(context, m).getName() + " "
                        + FirmwareDownload.file(context, m).length());
            out.flush();
            ProcessBuilder b = new ProcessBuilder(fwprep, "install", "-keep",
                    "-firmware", FirmwareDownload.dir(context).getPath(),
                    "-root", staging.getPath(),
                    "-ikernel", libs + "/libikernel.so")
                    .directory(home)
                    .redirectError(new File(home, "fwprep.log"));
            process = b.start();
            status.pid = pid(process);
            out.println("running pid=" + status.pid + " " + fwprep);
            out.flush();
            if (stopped) process.destroy();
            boolean finished = false;
            long wrote = System.nanoTime();
            java.util.List<String> said = new java.util.ArrayList<>();
            try (BufferedReader r = new BufferedReader(new InputStreamReader(process.getInputStream()))) {
                for (String line; (line = r.readLine()) != null; ) {
                    long now = System.nanoTime();
                    if (model.line(line)) {
                        publish();
                        finished |= "done".equals(model.stepName());
                        if (model.step < 0) finished |= model.phase == InstallProgress.Phase.DONE;
                        if (now - wrote >= LOG_EVERY_NANOS) {
                            out.println("line " + stamp() + " " + model.diagnostic(now));
                            out.flush();
                            wrote = now;
                        }
                    } else {
                        // Anything else fwprep prints is kept, a line at a time, bounded;
                        // the last few are kept in memory too, because a failure's own
                        // words are there (what newfs_apfs said before it stopped).
                        if (log.length() < LOG_BYTES) {
                            out.println("out " + line);
                            out.flush();
                        }
                        said.add(line);
                        while (said.size() > 6) said.remove(0);
                    }
                }
            }
            int exit = process.waitFor();
            status.freeAfter = Setup.freeStorage(context);
            publish();
            long now = System.nanoTime();
            out.println("exit " + exit + " finished=" + finished + " " + stamp()
                    + " and " + model.diagnostic(now));
            out.flush();
            if (stopped) {
                status.phase = Phase.IDLE;
                model.phase = InstallProgress.Phase.IDLE;
                return false;
            }
            if (exit != 0 || !finished) {
                // The process's own words first: "newfs_apfs did not format disk0s1 (...)"
                // and the crash report line after it say what to fix; the exit status says
                // nothing. fwprep.log is the fallback for what stderr alone holds.
                // The report's register dump is half the line count and says nothing about
                // what to fix; the signal, the instruction and the image do.
                java.util.List<String> keep = new java.util.ArrayList<>();
                for (String line : said)
                    if (!line.trim().startsWith("x0 ") && !line.trim().startsWith("x4 ")
                            && !line.trim().startsWith("x8 ") && !line.trim().startsWith("x12"))
                        keep.add(line);
                String own = String.join(" | ", keep);
                String why = own.isEmpty() ? tail(new File(home, "fwprep.log"), 4) : own;
                if (why == null || why.isEmpty()) why = "fwprep exited with " + exit;
                // A process that was killed says nothing itself: its status is the only clue,
                // and on a phone the killer is Android's low memory killer (a huge install on
                // a device that is also running Android) as often as a fault in fwprep.
                if (exit == 137 || exit == 9)
                    why += " (the process was killed: memory, or a signal)";
                model.fail(why);
                publish();
                throw new IOException(why);
            }
            if (root.exists() && !deleteTree(root)) throw new IOException("cannot remove the old " + root);
            if (!staging.renameTo(root)) throw new IOException("cannot rename " + staging);
            model.complete();
            publish();
            // Only now, with the whole root in place, do the downloaded images go: a later
            // failure would need them again, and they take hours to download.
            out.println("committed " + stamp() + " free=" + status.freeAfter);
            FirmwareDownload.delete(context);
            out.println("sources deleted " + stamp());
            Log.i(TAG, "firmware installed");
            return true;
        } catch (IOException | InterruptedException | RuntimeException e) {
            model.fail(e.getMessage() != null ? e.getMessage() : e.toString());
            publish();
            append(describe(e));
            Log.e(TAG, "firmware install failed (files/install.log)", e);
            status.error = model.error;
            status.phase = Phase.FAILED;
            return false;
        } finally {
            process = null;
            append("end " + stamp() + " free=" + Setup.freeStorage(context) + " " + model.diagnostic(System.nanoTime()));
            String stderr = tail(new File(Kernel.home(context), "fwprep.log"), 12);
            if (stderr != null && !stderr.isEmpty()) append("stderr " + stderr);
        }
    }

    /** The model's phase in this class's words (the two enums are the same four states). */
    private static Phase phase(InstallProgress.Phase p) {
        switch (p) {
            case RUNNING: return Phase.RUNNING;
            case DONE: return Phase.DONE;
            case FAILED: return Phase.FAILED;
            default: return Phase.IDLE;
        }
    }

    /** Copies the model to the guide's Status; one writer (the install's thread). */
    private void publish() {
        if (stopped) return;
        status.step = model.step;
        status.done = model.done;
        status.rate = model.rate;
        status.files = model.files;
        status.stepBytes = model.stepBytes;
        status.stepTotal = model.stepTotal;
        status.idle = model.idle;
        status.lastLine = model.lastLineNanos;
        status.error = model.error;
        if (model.phase != InstallProgress.Phase.IDLE) status.phase = phase(model.phase);
    }

    private void append(String text) {
        try (FileWriter w = new FileWriter(log, true); PrintWriter out = new PrintWriter(w)) {
            out.println(text);
        } catch (IOException e) {
            Log.w(TAG, "cannot write " + log, e);
        }
    }

    private static String describe(Throwable e) {
        StringWriter s = new StringWriter();
        e.printStackTrace(new PrintWriter(s));
        return s.toString().trim();
    }

    /** The last lines of a log: what fwprep said on stderr, in its own words. */
    private static String tail(File f, int n) {
        if (!f.isFile()) return null;
        try (java.io.RandomAccessFile r = new java.io.RandomAccessFile(f, "r")) {
            long from = Math.max(0, r.length() - 4096);
            byte[] b = new byte[(int) (r.length() - from)];
            r.seek(from);
            r.readFully(b);
            String[] lines = new String(b, "UTF-8").trim().split("\n");
            StringBuilder s = new StringBuilder();
            for (int i = Math.max(0, lines.length - n); i < lines.length; i++)
                s.append(s.length() > 0 ? " | " : "").append(lines[i].trim());
            return s.toString();
        } catch (IOException e) {
            return null;
        }
    }

    /** Memory Android has to give, as it reports it: what the low memory killer looks at. */
    private long availableMemory() {
        android.app.ActivityManager.MemoryInfo m = new android.app.ActivityManager.MemoryInfo();
        context.getSystemService(android.app.ActivityManager.class).getMemoryInfo(m);
        return m.availMem;
    }

    private static String stamp() {
        return String.format(Locale.ROOT, "%tF %tT", System.currentTimeMillis(), System.currentTimeMillis());
    }

    private static String androidVersion() {
        return "Android " + Build.VERSION.RELEASE + " API " + Build.VERSION.SDK_INT;
    }

    private static String abi() {
        String[] a = Build.SUPPORTED_ABIS;
        return a.length > 0 ? a[0] : "?";
    }

    /** The process's pid where the platform says (Process.pid() is Android 9 and later). */
    @SuppressWarnings("NewApi")
    private static int pid(Process p) {
        try {
            if (Build.VERSION.SDK_INT >= 28) {
                Object v = Process.class.getMethod("pid").invoke(p);
                if (v instanceof Number) return ((Number) v).intValue();
            }
        } catch (ReflectiveOperationException e) {
            // not to be had here
        }
        return -1;
    }

    private static boolean deleteTree(File f) {
        if (f.isDirectory() && !java.nio.file.Files.isSymbolicLink(f.toPath())) {
            File[] all = f.listFiles();
            if (all != null) for (File c : all) deleteTree(c);
        }
        return f.delete() || !f.exists();
    }
}
