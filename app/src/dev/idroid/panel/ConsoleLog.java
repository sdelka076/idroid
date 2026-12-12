package dev.idroid.panel;

import java.util.ArrayList;
import java.util.List;

/**
 * The last lines of what is running, for the screen: ikernel's output (its own log and its
 * crash reports) and this app's remarks about the boot. A ring buffer, so that a boot that
 * has gone wrong shows why instead of a frozen screen, and nothing grows without bound.
 *
 * <p>ikernel writes its log to files/ikernel.log (Kernel.boot). This reads it as it grows —
 * a tail, not a pipe — so the log is still there after the app process is gone, and the
 * screen can show it from the start of the attempt.
 */
final class ConsoleLog {
    /** Kept lines: enough for a boot going wrong, small enough to draw. */
    static final int CAPACITY = 400;

    private final List<String> lines = new ArrayList<>();
    private long read;            // bytes of the file already read
    private long lastChangeNanos; // System.nanoTime of the last line the system gave, 0 for none
    private long startedNanos = System.nanoTime();  // a new log starts the count again
    private String beat;        // the newest heartbeat: one line, not one every five seconds
    private String ending;      // the last line of the log, when it is the boot's end
    private String kernelFault; // the kernel's own crash, which is not a guest's
    private String kernelInsn;  // the instruction the kernel said it stopped on, if it did
    private String path;

    /**
     * Starts over, unless it is the same log: an activity made again while its process lives
     * (out of the app and back in) is the same boot, and clearing the lines and starting the
     * count again made a running boot look like one that had just begun.
     */
    synchronized void reset(String file) {
        if (path != null && path.equals(file)) {
            add("app: the app was opened again; this boot's log carries on");
            return;
        }
        lines.clear();
        path = file;
        read = 0;
        beat = null;
        lastChangeNanos = 0;
        startedNanos = System.nanoTime();
        add("— " + file + " —");
    }

    /** Reads what was appended since the last call; returns whether anything came. */
    synchronized boolean poll() {
        if (path == null) return false;
        java.io.File f = new java.io.File(path);
        if (!f.isFile()) return false;
        long length = f.length();
        if (length < read) {  // the file was replaced: read it from the start
            read = 0;
            lines.clear();
        }
        if (length == read) return false;
        boolean added = false;
        try (java.io.RandomAccessFile r = new java.io.RandomAccessFile(f, "r")) {
            r.seek(read);
            // A whole line at a time: a line half written waits for the next poll.
            byte[] buf = new byte[(int) Math.min(length - read, 256 * 1024)];
            int n = r.read(buf);
            if (n <= 0) return false;
            int end = lastNewline(buf, n);
            if (end <= 0) return false;  // nothing complete yet
            String text = new String(buf, 0, end, "UTF-8");
            read += end;
            for (String line : text.split("\n")) {
                add(line);
                ending = line.contains("the boot is over") ? line : ending;
                // The kernel itself faulting: no guest has started, and no guest ever will on
                // this build, so the screen must say that rather than a growing quiet time.
                kernelFault = line.contains("ikernel: host fault") ? line : kernelFault;
                kernelInsn = line.contains("ikernel stopped on insn") ? line.trim() : kernelInsn;
            }
            lastChangeNanos = System.nanoTime();
            added = true;
        } catch (java.io.IOException e) {
            add("cannot read " + path + ": " + e);
            added = true;
        }
        return added;
    }

    /** This app's own remark, on the same screen. */
    synchronized void note(String line) {
        add("app: " + line);
    }

    /**
     * Is this line a boot's story, or is it detail that buries the story? The screen has room
     * for about forty lines and one crash report is seventy: a log that opened with a stack
     * dump and forty kqueue dumps hid the two lines that mattered (a guest's abort(), and the
     * end of the system's launchd). The file keeps everything; the screen keeps this.
     */
    static boolean shownOnScreen(String line) {
        if (line.isEmpty()) return true;
        char c = line.charAt(0);
        if (c == ' ' || c == '\t') return false;                       // registers, frames, knote/kq dumps
        if (line.startsWith("  ")) return false;
        return true;                                                   // the head of every report
    }

    /**
     * How long the system has been quiet, in ms: -1 when it never said anything. A duration,
     * not a timestamp, so that the caller's clock (elapsedRealtime) and this one (nanoTime)
     * cannot be compared by mistake -- they were, and every beat said "waiting".
     */
    synchronized long quietMillis() {
        return lastChangeNanos == 0 ? -1 : (System.nanoTime() - lastChangeNanos) / 1_000_000L;
    }

    /**
     * The heartbeat: a line that says the screen is alive and how long the log has been quiet.
     * Written to the file, drawn on the screen last (it is the newest line), and not counted
     * as a change -- it is not news from the system.
     */
    synchronized void beat(String quiet) {
        // One line, replaced each time: appending every five seconds filled the screen's four
        // hundred lines with heartbeats within half an hour and pushed the boot's own log out
        // of it -- the log looked empty while the phone said "0s in" for hours. The file keeps
        // the beats, because there the timeline is worth having.
        beat = "app: alive " + (System.nanoTime() - startedNanos) / 1_000_000_000L + "s in, " + quiet;
        LogFile.write(beat);
    }

    /**
     * Why the boot ended, if the log's own last words said so (the kernel writes them when the
     * system's launchd is gone): null while the log has not said it. The kernel cannot say this
     * about itself -- that line is written by the process that then ends -- so this is read
     * afterwards, by the app, which outlives it.
     */
    synchronized String ending() {
        return ending;
    }

    /** The line ikernel wrote when it faulted itself (null while it has not). */
    synchronized String kernelFault() {
        return kernelFault;
    }

    /**
     * The instruction a fault in ikernel itself stopped on, as ikernel said it (null when it
     * said nothing). A phone's operator can send this line and nothing else, and the one
     * address in it names the instruction: without it a log's last word is a number.
     */
    synchronized String kernelInsn() {
        return kernelInsn;
    }

    synchronized List<String> lines() {
        return new ArrayList<>(lines);
    }

    /** The lines the screen shows: {@link #shownOnScreen} of the newest, still CAPACITY-bounded. */
    synchronized List<String> screenLines() {
        List<String> out = new ArrayList<>();
        for (String line : lines) if (shownOnScreen(line)) out.add(line);
        if (beat != null) out.add(beat);   // the newest thing said is this app's own
        return out;
    }

    /**
     * A count of what the whole log holds and what was kept off the screen, so that a summary
     * row can say so instead of leaving a reader to wonder what is missing.
     */
    synchronized int hidden() {
        int kept = 0;
        for (String line : lines) if (shownOnScreen(line)) kept++;
        return lines.size() - kept;
    }

    private void add(String line) {
        line = line.length() > 400 ? line.substring(0, 400) + "…" : line;
        lines.add(line);
        while (lines.size() > CAPACITY) lines.remove(0);
        LogFile.write(line);
    }

    /**
     * The same lines in a file a person can take off the phone: Android restricts an app's own
     * directory (/data/data/dev.idroid.panel/files, where ikernel.log is) to the app itself, so
     * no file manager and no cable reaches it — which is why this app's log could be seen on the
     * screen and nowhere else. This one is in the app's Documents directory (MainActivity names
     * it: Android/data/dev.idroid.panel/files/Documents on Android 11 and later), one file per
     * boot, bounded, and the path is the screen's second line.
     */
    static final class LogFile {
        private static final long MAX = 2L * 1024 * 1024;   // plenty for a boot, bounded for the disk
        private static java.io.File file;
        private static java.io.Writer writer;

        private LogFile() { }

        /**
         * The file, made on first use; null where there is no place for it. Its directory is
         * the caller's: this class knows nothing of Android, so that the host's test (which
         * has no Android) compiles and runs it. MainActivity picks the directory.
         */
        static synchronized java.io.File startAt(java.io.File to, String why) {
            // The same file, still open, is this run's: an activity made again must not cut
            // one boot's log in two, and must not start its clock again.
            if (writer != null && file != null && file.equals(to)) return file;
            stop();
            startedNanos = System.nanoTime();
            file = to;
            try {
                writer = new java.io.OutputStreamWriter(new java.io.FileOutputStream(file, false), "UTF-8");
                writer.write("# iDroid log: " + why + "\n# " + new java.util.Date() + "\n");
                writer.flush();
            } catch (java.io.IOException e) {
                writer = null;
                file = null;
            }
            return file;
        }

        /**
         * A bound, but not the end: past MAX the file moves to "<name>-2.log" and this one
         * starts again with a header that says where the part before it went. Stopping here
         * (the old behaviour) left the reader with "# (log stopped at 2 MB)" and nothing
         * after it -- a boot that was still running read as one that had ended, which is the
         * same lie the fixed filename told.
         */
        // Seconds since the boot started. The file had a wall clock and no elapsed time, and a
        // reader could not tell a boot that took three minutes from one that took three hours.
        // Seconds since the log started: a reader could not tell a boot of three minutes from
        // one of three hours (there was one of two hours, whose file held three minutes).
        // java.lang only, like the rest of this class: the host's test compiles it without Android.
        private static long startedNanos;

        private static final java.text.SimpleDateFormat CLOCK =
                new java.text.SimpleDateFormat("HH:mm:ss.SSS", java.util.Locale.ROOT);

        static synchronized void write(String line) {
            if (writer == null) return;
            for (int attempt = 0; attempt < 3; ++attempt) {
                try {
                    // Is this part at its bound? Then it ends here and the line goes to the
                    // next part: the line is never dropped, and the file never stops at a
                    // sentence like "# (log stopped at 2 MB)" while the boot goes on.
                    if (file.isFile() && file.length() > MAX && rotate()) continue;
                    writer.write(String.format(java.util.Locale.ROOT, "%6.1fs ",
                            (System.nanoTime() - startedNanos) / 1e9));
                    writer.write(CLOCK.format(new java.util.Date()));
                    writer.write(' ');
                    writer.write(line);
                    writer.write("\n");
                    writer.flush();     // a crash loses nothing that was said before it
                    return;
                } catch (java.io.IOException e) {
                    writer = null;
                    return;
                }
            }
        }

        /**
         * Ends the part that is open and starts the next one: the part becomes "<name>.partN.log"
         * and a new file takes its place, with a header that says which part came before. False
         * where the file cannot move (then this part goes on, past its bound, rather than
         * losing the line).
         */
        private static boolean rotate() {
            java.io.File next = partOf(file, 2);
            for (int guard = 0; next.isFile() && guard < 100; ++guard) next = partOf(file, partNumber(next) + 1);
            if (!file.renameTo(next)) return false;
            try {
                writer.close();
            } catch (java.io.IOException ignored) {
                // the part is closed or not; the next one opens either way
            }
            writer = null;
            java.io.File part = file;
            try {
                writer = new java.io.OutputStreamWriter(new java.io.FileOutputStream(part, false), "UTF-8");
                writer.write("# iDroid log: the part after " + next.getName() + " (this boot went on)\n");
                writer.write("# " + new java.util.Date() + "\n");
                writer.write("# (the part before is " + next.getName() + ", which ended at "
                        + (MAX >> 20) + " MB)\n");
                writer.flush();
                return true;
            } catch (java.io.IOException e) {
                writer = null;
                return false;
            }
        }

        /**
         * "idroid-2026-12-12_09-52-08.log" -> "idroid-2026-12-12_09-52-08.part2.log". The part
         * number is a suffix of its own and is never the last number of the name: the name
         * already ends in "-08" (seconds), and reading that as a part number put a
         * continuation in "idroid-...-09-52-2.log", a file whose name no longer says which
         * boot it belongs to.
         */
        private static java.io.File partOf(java.io.File f, int n) {
            String name = f.getName();
            String base = name.endsWith(".log") ? name.substring(0, name.length() - 4) : name;
            int part = base.lastIndexOf(".part");
            if (part > 0) base = base.substring(0, part);
            return new java.io.File(f.getParentFile(), base + ".part" + n + ".log");
        }

        private static int partNumber(java.io.File f) {
            String name = f.getName();
            int part = name.lastIndexOf(".part");
            if (part < 0) return 1;
            int dot = name.indexOf('.', part + 5);
            try {
                return Integer.parseInt(name.substring(part + 5, dot < 0 ? name.length() : dot));
            } catch (RuntimeException x) {
                return 1;
            }
        }

        static synchronized java.io.File current() {
            return file;
        }

        static synchronized void stop() {
            if (writer != null) {
                try {
                    writer.flush();
                    writer.close();
                } catch (java.io.IOException ignored) {
                    // nothing left to say about it
                }
            }
            writer = null;
        }
    }

    private static int lastNewline(byte[] b, int n) {
        for (int i = n - 1; i >= 0; i--) if (b[i] == '\n') return i + 1;
        return 0;
    }
}
