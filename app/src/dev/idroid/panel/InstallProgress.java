package dev.idroid.panel;

/**
 * What the install has done, and what it says about it: fwprep's lines on stdout
 * (tools/fwprep/progress.go) read in one place, by one piece of code, so that the guide and
 * the notification cannot disagree about it.
 *
 * <p>The unpacking writes bytes: a count of files says nothing about how much of the volume
 * is there (a thousand small files and one 4 GB file are not progress of the same kind).
 * Every line therefore names its unit ("progress 3500000000 bytes"); a line written without
 * one, by an older fwprep, is read as the bytes-then-files pair the unpacking has always
 * printed. Neither is ever guessed the other way round: reading the count of files as bytes
 * is what made a whole step show 0 % and an estimate of thousands of hours.
 *
 * <p>No Android here: this is the part worth testing on a computer (tests/host).
 */
final class InstallProgress {

    /** The steps fwprep names, and the bytes each writes (this firmware's, 18.6.2/22G100). */
    static final String[] STEPS = {"system", "cryptex", "cache", "registry", "data"};
    static final long[] WEIGHTS = {14_487_942_246L, 7_641_786_443L, 1_500_000_000L, 10_000_000L, 300_000_000L};
    static final long TOTAL;

    static {
        long t = 0;
        for (long w : WEIGHTS) t += w;
        TOTAL = t;
    }

    /** A step that has not moved for this long is reported as idle (a heartbeat says if it lives). */
    static final long IDLE_SECONDS = 15;
    /** No heartbeat for this long and the process, not the step, is what stopped answering. */
    static final long SILENCE_SECONDS = 12;
    /** An estimate beyond this is not an estimate: it is hidden (the install's own numbers stay). */
    static final long MAX_ETA_SECONDS = 7L * 24 * 3600;
    /** The window the rate is measured over: a longer one than the bar's own updates. */
    private static final long RATE_WINDOW_NANOS = 8_000_000_000L;

    enum Phase { IDLE, RUNNING, DONE, FAILED }

    // ---- what it has done (read by the guide and the notification) ----
    volatile Phase phase = Phase.IDLE;
    volatile int step = -1;          // index in STEPS, -1 before the first
    volatile long done;              // in TOTAL's units: bytes
    volatile double rate;            // bytes a second
    volatile String error;
    /** The step's own numbers, for a reader that wants them (bytes written of its weight). */
    volatile long stepBytes, stepTotal;
    volatile long files;
    /** Seconds since anything moved, as fwprep's heartbeat last said it; -1 if no heartbeat. */
    volatile long idle = -1;
    volatile long lastLineNanos;     // when any line arrived
    volatile long lastMoveNanos;     // when `done` last grew

    private long base;               // the weight of the steps already done
    private long lastBytes = -1;     // the step's last bytes, to notice that they did not move
    private long cacheTotal = -1;    // the cache step's count of files
    private long sampleAt, sampleDone;
    private boolean finished;

    InstallProgress() {
        reset();
    }

    void reset() {
        phase = Phase.IDLE;
        step = -1;
        done = 0;
        rate = 0;
        error = null;
        stepBytes = stepTotal = 0;
        files = 0;
        idle = -1;
        lastLineNanos = lastMoveNanos = System.nanoTime();
        base = 0;
        lastBytes = -1;
        cacheTotal = -1;
        sampleAt = lastLineNanos;
        sampleDone = 0;
        finished = false;
    }

    void start() {
        reset();
        phase = Phase.RUNNING;
    }

    // ---- fwprep's lines ----

    /** Reads one line of fwprep's stdout; returns whether it was one of the protocol's. */
    boolean line(String raw) {
        if (raw == null) return false;
        String text = raw.trim();
        if (text.isEmpty()) return false;
        String[] w = text.split("\\s+");
        long now = System.nanoTime();
        try {
            if (w[0].equals("step")) {
                if (w.length > 1) step(w[1], now);
                return true;
            }
            if (w[0].equals("progress")) {
                if (w.length >= 2) progress(w, now);
                return true;
            }
            if (w[0].equals("heartbeat")) {
                if (w.length >= 5) heartbeat(w, now);
                return true;
            }
            if (w[0].equals("error")) {
                error = text.length() > 6 ? text.substring(6).trim() : "fwprep failed";
                lastLineNanos = now;
                return true;
            }
        } catch (NumberFormatException e) {
            // A line that does not parse says nothing about progress: it is not a reason to
            // show a number that is not the install's.
            return false;
        }
        return false;
    }

    private void step(String name, long now) {
        if (step >= 0) base += WEIGHTS[step];
        int next = indexOf(name);
        if (name.equals("done")) {
            finished = true;
            step = -1;
        } else {
            step = next;
        }
        lastBytes = -1;
        cacheTotal = -1;
        files = 0;
        stepBytes = 0;
        stepTotal = step >= 0 ? WEIGHTS[step] : 0;
        done = Math.min(TOTAL, base);
        lastLineNanos = now;
        lastMoveNanos = now;
        // A new step starts the rate over: the weight just banked is not a burst of writing.
        sampleAt = now;
        sampleDone = done;
    }

    private void progress(String[] w, long now) {
        if (step < 0 || step >= WEIGHTS.length) return;
        String unit = w.length >= 3 ? w[2] : null;
        if (w.length >= 3 && !isNumber(w[2])) {
            // "progress N bytes" (the unpacking), "files", "items": only bytes count.
            long n = Long.parseLong(w[1]);
            if (unit.equals("bytes")) setBytes(n, now);
            else if (unit.equals("files")) files = n;
            else lastLineNanos = now;
            return;
        }
        // A line without a unit: the unpacking has always printed "bytes files" ("done total"
        // for the steps that count files), so the first number is the step's own progress in
        // whatever that step counts. Unpacking counts bytes.
        long a = Long.parseLong(w[1]);
        if (step <= 1) {
            setBytes(a, now);
        } else {
            long total = w.length >= 3 ? Long.parseLong(w[2]) : cacheTotal;
            cacheTotal = total;
            if (total > 0) {
                long part = Math.min(WEIGHTS[step], WEIGHTS[step] * a / total);
                done = Math.min(TOTAL, base + part);
                stepBytes = part;
                lastLineNanos = now;
                lastMoveNanos = now;
                sample(now);
            }
        }
    }

    private void setBytes(long bytes, long now) {
        long part = Math.min(bytes, WEIGHTS[step]);
        if (bytes != lastBytes) {
            lastBytes = bytes;
            lastMoveNanos = now;
            sample(now);   // the rate is of the bytes that arrived, not of the lines that came
        }
        done = Math.min(TOTAL, base + part);
        stepBytes = part;
        stepTotal = WEIGHTS[step];
        lastLineNanos = now;
    }

    private void heartbeat(String[] w, long now) {
        lastLineNanos = now;
        idle = Long.parseLong(w[4]);
        if (w.length >= 4) files = Math.max(files, Long.parseLong(w[3]));
        if (idle == 0 && lastBytes >= 0) lastMoveNanos = now;
    }

    // ---- the rate, and what is left ----

    /** Measures the rate over a window; a rate from a step that has stopped is not one. */
    private void sample(long now) {
        if (sampleAt == 0) {
            sampleAt = now;
            sampleDone = done;
            return;
        }
        long dt = now - sampleAt;
        if (dt < RATE_WINDOW_NANOS) return;
        double r = (done - sampleDone) * 1e9 / dt;
        rate = r < 0 ? 0 : (rate == 0 ? r : 0.6 * rate + 0.4 * r);
        sampleAt = now;
        sampleDone = done;
    }

    /**
     * The rate to use now: the measured one, and none at all when the step has not moved for
     * a while (it is waiting, not writing) — an estimate from a rate that stopped is a lie.
     * Asked per call rather than written into `rate`, so a reader never changes the model.
     */
    private double liveRate(long now) {
        if (lastLineNanos <= 0 || now - lastMoveNanos > IDLE_SECONDS * 1_000_000_000L) return 0;
        return rate;
    }

    /** The step's progress as the bar shows it: thousandths of the whole. */
    int permille() {
        long d = done;
        if (d <= 0) return 0;
        long p = d * 1000 / TOTAL;
        return (int) Math.min(1000, Math.max(1, p));  // 0 < done: not nothing
    }

    /** Seconds left, or -1 when there is no honest estimate (no rate, or one beyond a week). */
    long etaSeconds(long now) {
        double r = liveRate(now);
        if (r <= 0) return -1;
        long left = TOTAL - done;
        if (left <= 0) return 0;
        double s = left / r;
        if (s > MAX_ETA_SECONDS) return -1;
        return (long) s;
    }

    /**
     * The step is alive but has written nothing for a while: its units are waiting on
     * something (an AEA key, newfs_apfs, the disk). True only while the process still speaks.
     */
    boolean idle(long now) {
        if (phase != Phase.RUNNING || step < 0) return false;
        return idleFor(now) >= IDLE_SECONDS && lastLineNanos > 0
                && now - lastLineNanos < SILENCE_SECONDS * 1_000_000_000L;
    }

    /** fwprep itself has not said anything for a while: the process, not the step, is stuck. */
    boolean silent(long now) {
        return phase == Phase.RUNNING && lastLineNanos > 0
                && now - lastLineNanos >= SILENCE_SECONDS * 1_000_000_000L;
    }

    long idleFor(long now) {
        if (idle >= 0) return idle;
        return (now - lastMoveNanos) / 1_000_000_000L;
    }

    /** One line for files/install.log: what a report of a stuck install needs to say. */
    String diagnostic(long now) {
        return "phase=" + phase + " step=" + stepName() + " done=" + done + " base=" + base
                + " bytes=" + stepBytes + "/" + stepTotal + " files=" + files
                + " rate=" + (long) rate + " idle=" + idleFor(now) + "s quiet=" + (now - lastLineNanos) / 1_000_000_000L + "s"
                + (error != null ? " error=" + error : "");
    }

    String stepName() {
        int s = step;
        if (s >= 0 && s < STEPS.length) return STEPS[s];
        return finished ? "done" : null;
    }

    /** A failure the process did not describe (a signal, a closed pipe): its own words. */
    void fail(String why) {
        error = why;
        phase = Phase.FAILED;
        rate = 0;
    }

    void complete() {
        done = TOTAL;
        phase = Phase.DONE;
        rate = 0;
        finished = true;
    }

    static boolean isNumber(String s) {
        if (s.isEmpty()) return false;
        for (int i = 0; i < s.length(); i++)
            if (!Character.isDigit(s.charAt(i))) return false;
        return true;
    }

    static int indexOf(String name) {
        for (int i = 0; i < STEPS.length; i++) if (STEPS[i].equals(name)) return i;
        return -1;
    }
}
