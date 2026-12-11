package dev.idroid.panel;

import android.content.Context;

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
    private long read;          // bytes of the file already read
    private String path;

    /** Starts over: a new boot's log is a new log. */
    synchronized void reset(String file) {
        lines.clear();
        path = file;
        read = 0;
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
            for (String line : text.split("\n")) add(line);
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

    synchronized List<String> lines() {
        return new ArrayList<>(lines);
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
     * screen and nowhere else. This one is in the Documents directory the system hands to apps
     * (Android/data/dev.idroid.panel/files/Documents on Android 11 and later; the app's external
     * files directory below), one file per boot, bounded, and the path is on the screen's log.
     */
    static final class LogFile {
        private static final long MAX = 2L * 1024 * 1024;   // plenty for a boot, bounded for the disk
        private static java.io.File file;
        private static java.io.Writer writer;

        private LogFile() { }

        /** The file this app writes to, made on first use; null where there is no place for it. */
        static java.io.File start(Context c, String why) {
            stop();
            java.io.File dir = null;
            try {
                dir = c.getExternalFilesDir("Documents");   // no permission from Android 4.4 up
            } catch (RuntimeException ignored) {
                // no external storage this moment (a card unmounted): the app's own directory then
            }
            if (dir == null) dir = new java.io.File(c.getFilesDir(), "logs");
            if (!dir.isDirectory() && !dir.mkdirs()) return null;
            return startAt(new java.io.File(dir, "idroid.log"), why);
        }

        /** The same at a named path: what the host's test runs, where there is no Android. */
        static synchronized java.io.File startAt(java.io.File to, String why) {
            stop();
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

        /** Stops at a bound: a boot that runs for days must not fill the phone. */
        static synchronized void write(String line) {
            if (writer == null) return;
            try {
                if (file.length() > MAX) {
                    writer.write("# (log stopped at " + (MAX >> 20) + " MB)\n");
                    writer.flush();
                    writer = null;
                    return;
                }
                writer.write(line);
                writer.write("\n");
                writer.flush();     // a crash loses nothing that was said before it
            } catch (java.io.IOException e) {
                writer = null;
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
