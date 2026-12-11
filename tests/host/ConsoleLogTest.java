package dev.idroid.panel;

import java.io.File;
import java.io.FileOutputStream;
import java.io.OutputStreamWriter;
import java.io.Writer;
import java.nio.charset.StandardCharsets;
import java.util.List;

/**
 * The screen's log, on a computer: it reads what ikernel appends, waits for whole lines, and
 * keeps a bounded tail. Run by .github/workflows/apk-android.yml (no Android, so nothing of
 * this depends on a phone to be known to work):
 *
 *   javac -d build/install-test app/src/dev/idroid/panel/ConsoleLog.java tests/host/ConsoleLogTest.java
 *   java -cp build/install-test dev.idroid.panel.ConsoleLogTest
 */
public final class ConsoleLogTest {
    private static int checks, failures;

    public static void main(String[] args) throws Exception {
        File file = File.createTempFile("ikernel", ".log");
        file.deleteOnExit();
        ConsoleLog log = new ConsoleLog();
        log.reset(file.getPath());

        check("reset: a note of its own", log.lines().size() == 1, log.lines().toString());
        check("nothing yet: no change", !log.poll(), "polled");

        append(file, "ikernel: booting\nikernel: launchd up\n");
        check("appended: read", log.poll(), "not read");
        check("appended: both lines", log.lines().size() == 3, log.lines().toString());
        check("appended: content", log.lines().get(2).equals("ikernel: launchd up"), log.lines().get(2));

        // Half a line is not a line: it waits, so a report is never shown cut in two.
        append(file, "ikernel: half a li");
        check("partial: not read as a line", !log.poll(), "read a partial line");
        check("partial: nothing added", log.lines().size() == 3, log.lines().toString());
        append(file, "ne\n");
        check("partial: completed", log.poll(), "not read");
        check("partial: joined", log.lines().get(3).equals("ikernel: half a line"), log.lines().get(3));

        // A crash report's lines are long: kept, not dropped.
        StringBuilder longLine = new StringBuilder();
        for (int i = 0; i < 60; i++) longLine.append("x");
        append(file, "  insn dac123f0 at /usr/lib/dyld+0xaaa8 " + longLine + "\n");
        log.poll();
        check("long line kept", log.lines().get(log.lines().size() - 1).contains("dac123f0"), "lost");

        // Bounded: a boot that goes wrong for hours must not grow the screen's memory.
        StringBuilder many = new StringBuilder();
        for (int i = 0; i < ConsoleLog.CAPACITY + 100; i++) many.append("line ").append(i).append('\n');
        append(file, many.toString());
        log.poll();
        List<String> lines = log.lines();
        check("ring: bounded", lines.size() <= ConsoleLog.CAPACITY, lines.size() + " lines");
        check("ring: keeps the newest", lines.get(lines.size() - 1).equals("line " + (ConsoleLog.CAPACITY + 99)),
                lines.get(lines.size() - 1));

        // A new boot replaces the file: read from the start again, not from an old offset.
        try (Writer w = new OutputStreamWriter(new FileOutputStream(file, false), StandardCharsets.UTF_8)) {
            w.write("fresh\n");
        }
        check("replaced: read again", log.poll(), "not read");
        check("replaced: content", log.lines().get(log.lines().size() - 1).equals("fresh"),
                log.lines().get(log.lines().size() - 1));

        // The file a person takes off the phone: the same lines, in a file that outlives the
        // screen, and bounded. (The place is the app's; here it is any directory.)
        File pub = new File(file.getParentFile(), "documents/idroid.log");
        pub.getParentFile().mkdirs();
        ConsoleLog.LogFile.startAt(pub, "test");
        log.note("a line after the file was made");
        ConsoleLog.LogFile.stop();
        String text = new String(java.nio.file.Files.readAllBytes(pub.toPath()), StandardCharsets.UTF_8);
        check("file: made", text.startsWith("# iDroid log: test"), text.lines().findFirst().orElse(""));
        check("file: has the lines", text.contains("a line after the file was made"), text.length() + " bytes");
        // "<elapsed>s HH:MM:SS.mmm app: ...": both clocks, because one without the other
        // answered neither "when" nor "how long into the run".
        check("file: a time for each line", java.util.regex.Pattern
                .compile("(?m)^ *[0-9]+[.][0-9]s [0-9][0-9]:[0-9][0-9]:[0-9][0-9][.][0-9][0-9][0-9] app: a line after")
                .matcher(text).find(), "no clock on the line");
        check("file: a whole line at a time", text.endsWith("\n"), "no trailing newline");

        // A second run must not empty the first run's file: that is what a fixed name did, and
        // 343 s of one boot were lost to it. And the heartbeat is a line like any other.
        File dir = file.getParentFile();
        ConsoleLog second = new ConsoleLog();
        File two = new File(dir, "idroid-2026-12-11_09-30-00.log");
        ConsoleLog.LogFile.startAt(two, "second run");
        second.note("a line of the second run");
        second.beat("0 s quiet");
        ConsoleLog.LogFile.stop();
        String one = new String(java.nio.file.Files.readAllBytes(pub.toPath()), StandardCharsets.UTF_8);
        String both = new String(java.nio.file.Files.readAllBytes(two.toPath()), StandardCharsets.UTF_8);
        check("second run: the first file survives", one.contains("a line after the file was made"),
                one.length() + " bytes");
        check("second run: its own file", both.contains("a line of the second run"), both.length() + " bytes");
        check("heartbeat: a line with the quiet time", both.contains("alive ") && both.contains("s in, 0 s quiet"),
                both.lines().filter(l -> l.contains("alive")).findFirst().orElse(""));

        System.out.println(checks + " checks, " + failures + " failures");
        if (failures > 0) System.exit(1);
    }

    private static void append(File f, String text) throws Exception {
        try (Writer w = new OutputStreamWriter(new FileOutputStream(f, true), StandardCharsets.UTF_8)) {
            w.write(text);
        }
    }

    private static void check(String what, boolean ok, String detail) {
        checks++;
        if (!ok) {
            failures++;
            System.out.println("FAIL " + what + " (" + detail + ")");
        }
    }
}
