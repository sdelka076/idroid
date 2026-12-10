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
        lines.add(line.length() > 400 ? line.substring(0, 400) + "…" : line);
        while (lines.size() > CAPACITY) lines.remove(0);
    }

    private static int lastNewline(byte[] b, int n) {
        for (int i = n - 1; i >= 0; i--) if (b[i] == '\n') return i + 1;
        return 0;
    }
}
