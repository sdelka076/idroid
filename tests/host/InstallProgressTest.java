package dev.idroid.panel;

/**
 * The install's progress, on a computer: the protocol fwprep writes (tools/fwprep/progress.go)
 * read as the numbers the guide and the notification show. Run by
 * .github/workflows/apk-android.yml:
 *
 *   javac -d build/install-test app/src/dev/idroid/panel/InstallProgress.java \
 *         tests/host/InstallProgressTest.java
 *   java -cp build/install-test dev.idroid.panel.InstallProgressTest
 *
 * No Android, no emulator: the part that was wrong (units, rounding, rate) is arithmetic, and
 * arithmetic is what a phone could not show to be wrong.
 */
public final class InstallProgressTest {
    private static int checks, failures;

    public static void main(String[] args) {
        unpackingProtocol();
        roundingIsNotZero();
        rateAndEta();
        intermittentMovement();
        unitsAreNeverGuessed();
        heartbeatAndStalls();
        otherSteps();
        System.out.println(checks + " checks, " + failures + " failures");
        if (failures > 0) System.exit(1);
    }

    // ---- the protocol the unpacking writes ----

    /** "progress <bytes> bytes" is the install's progress, whatever the file count. */
    private static void unpackingProtocol() {
        InstallProgress p = new InstallProgress();
        p.start();
        p.line("step system");
        // A thousand files and 3.5 GB written: the two numbers are not interchangeable.
        p.line("progress 3500000000 bytes");
        long want = 3_500_000_000L;
        check("unpacking: done is the byte count", p.done == want, p.done + " != " + want);
        check("unpacking: not the file count", p.done != 1000, "" + p.done);
        // 3.5 GB of 26.1 GB is about 13 %, not 0 %.
        int permille = p.permille();
        check("unpacking: permille is real progress", permille > 100 && permille < 200, "" + permille);
        // A unit-less line is the old pair: bytes first, then files. Bytes still win.
        p.line("progress 4000000000 2000");
        check("legacy pair: bytes first", p.done == 4_000_000_000L, "" + p.done);
        check("legacy pair: file count kept aside", p.files == 0 || p.files == 2000, "" + p.files);
        // "progress N files" is a file count and must never be taken for bytes.
        p.line("progress 5000 files");
        check("files unit: not progress", p.done == 4_000_000_000L, "" + p.done);
        check("files unit: counted", p.files == 5000, "" + p.files);
    }

    /** done > 0 means at least 1 %: integer division must not hide a whole step. */
    private static void roundingIsNotZero() {
        InstallProgress p = new InstallProgress();
        p.start();
        p.line("step system");
        p.line("progress 1 bytes");
        check("one byte: permille is not 0", p.permille() >= 1, "" + p.permille());
        p.line("progress 200000000 bytes");
        check("0.7 % of the whole: permille not 0", p.permille() >= 1, "" + p.permille());
        p.line("progress 0 bytes");
        check("nothing yet: permille is 0", p.permille() == 0, "" + p.permille());
        InstallProgress whole = new InstallProgress();
        whole.start();
        whole.line("step done");
        check("no step: permille 0", whole.permille() == 0, "" + whole.permille());
    }

    /** The rate is of bytes; a step that stops gives no estimate rather than a huge one. */
    private static void rateAndEta() {
        InstallProgress p = new InstallProgress();
        p.start();
        p.line("step system");
        long now = System.nanoTime();
        check("no progress: no estimate", p.etaSeconds(now) < 0, "" + p.etaSeconds(now));
        p.line("progress 100000000 bytes");
        p.line("progress 3000000000 bytes");   // moved
        check("moved: rate is not negative", p.rate >= 0, "" + p.rate);
        // A rate of nothing gives no estimate (not an infinite ETA of thousands of hours).
        InstallProgress still = new InstallProgress();
        still.start();
        still.line("step system");
        still.line("progress 900000 bytes");
        still.line("progress 900000 bytes");
        check("no movement: no estimate", still.etaSeconds(System.nanoTime()) < 0, "" + still.etaSeconds(System.nanoTime()));
    }

    /** Movement in bursts: the estimate follows the bytes, never the pauses. */
    private static void intermittentMovement() {
        InstallProgress p = new InstallProgress();
        p.start();
        p.line("step system");
        for (long b = 0; b <= 2_000_000_000L; b += 500_000_000L)
            p.line("progress " + b + " bytes");
        long eta = p.etaSeconds(System.nanoTime());
        check("bursts: an estimate exists or is honestly absent", eta < 0 || eta <= InstallProgress.MAX_ETA_SECONDS,
                "" + eta);
        check("bursts: progress kept", p.done == 2_000_000_000L, "" + p.done);
        for (int i = 0; i < 3; i++) p.line("progress 2000000000 bytes");
        check("bursts: repeating a value is not progress", p.done == 2_000_000_000L, "" + p.done);
    }

    /** Units are named: the wrong reading (files as bytes) can no longer happen. */
    private static void unitsAreNeverGuessed() {
        InstallProgress p = new InstallProgress();
        p.start();
        p.line("step system");
        p.line("progress 9000");                 // no unit: the old unpacking's "bytes files"
        long asBytes = p.done;
        p.line("progress 9000 files");
        check("a named unit overrides the guess", p.done == asBytes, p.done + " != " + asBytes);
        p.line("progress 3221225472 bytes");
        check("bytes line is the byte count", p.done == 3_221_225_472L, "" + p.done);
        check("bytes line is not the file count", p.done != 9000, "" + p.done);
        // Garbage does not become progress.
        boolean parsed = p.line("progress abc bytes");
        check("garbage: not parsed", !parsed, "" + parsed);
        check("garbage: progress unchanged", p.done == 3_221_225_472L, "" + p.done);
    }

    /** The heartbeat: a step with no progress still says it is there, and says how long. */
    private static void heartbeatAndStalls() {
        InstallProgress p = new InstallProgress();
        p.start();
        p.line("step system");
        p.line("progress 5000000000 bytes");
        p.line("heartbeat system 5000000000 2048 0");
        check("heartbeat: idle 0", p.idleFor(System.nanoTime()) == 0, "" + p.idleFor(System.nanoTime()));
        check("heartbeat: files", p.files == 2048, "" + p.files);
        p.line("heartbeat system 5000000000 2048 40");
        long now = System.nanoTime();
        check("heartbeat: idle grows", p.idleFor(now) == 40, "" + p.idleFor(now));
        check("heartbeat: waiting is reported", p.idle(now), "not idle");
        check("heartbeat: not silent", !p.silent(now), "silent");
        // No line at all: the process, not the step, is what stopped.
        InstallProgress quiet = new InstallProgress();
        quiet.start();
        quiet.line("step system");
        quiet.lastLineNanos = System.nanoTime() - (InstallProgress.SILENCE_SECONDS + 1) * 1_000_000_000L;
        check("quiet: silent", quiet.silent(System.nanoTime()), "not silent");
    }

    /** The steps that count files, and the step after them: weights add up, never past 100 %. */
    private static void otherSteps() {
        InstallProgress p = new InstallProgress();
        p.start();
        p.line("step system");
        p.line("progress 1000 bytes");
        p.line("step cryptex");
        check("cryptex: the system's weight is banked", p.done >= 1000, "" + p.done);
        p.line("progress 1000 bytes");
        p.line("step cache");
        p.line("progress 1 3");
        check("cache: a share of its weight", p.done > 0 && p.done < InstallProgress.TOTAL, "" + p.done);
        p.line("progress 3 3");
        p.line("step registry");
        p.line("step data");
        check("data: never past the whole", p.done <= InstallProgress.TOTAL, "" + p.done);
        p.line("step done");
        check("done: the whole", p.done == InstallProgress.TOTAL, "" + p.done);
        p.complete();
        check("complete: 100 %", p.permille() == 1000, "" + p.permille());
    }

    // ---- the little test harness ----

    private static void check(String what, boolean ok, String detail) {
        checks++;
        if (!ok) {
            failures++;
            System.out.println("FAIL " + what + " (" + detail + ")");
        }
    }
}
