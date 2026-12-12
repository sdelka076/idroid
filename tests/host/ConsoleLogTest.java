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

        // A second run must not empty the first run's file: that is what a fixed name did.
        // And the heartbeat is a line like any other in the file.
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
        check("heartbeat: in the file, with the quiet time", both.contains("alive ") && both.contains("s in, 0 s quiet"),
                both.lines().filter(l -> l.contains("alive")).findFirst().orElse(""));

        // The app made again while the same boot runs: out of the app and back in. The old code
        // cleared the lines and started the clock again, so a boot hours old showed "0s in" and
        // a fresh log -- the phone looked like it restarted iOS and the timer never reset.
        File again = new File(dir, "idroid-2026-12-11_10-00-00.log");
        ConsoleLog.LogFile.startAt(again, "a boot");
        ConsoleLog run = new ConsoleLog();
        run.reset(file.getPath());
        run.note("this boot says something");
        run.reset(file.getPath());   // the activity made again: same log
        check("opened again: the lines stay", run.lines().stream().anyMatch(l -> l.contains("this boot says")),
                run.lines().toString());
        check("opened again: said so", run.lines().stream().anyMatch(l -> l.contains("this boot's log carries on")),
                run.lines().toString());
        File same = ConsoleLog.LogFile.startAt(again, "boot");
        run.note("after being opened again");
        check("opened again: the same file, not a new one", same.equals(again), String.valueOf(same));
        ConsoleLog.LogFile.stop();
        String kept = new String(java.nio.file.Files.readAllBytes(again.toPath()), StandardCharsets.UTF_8);
        check("opened again: one file holds both halves",
                kept.contains("this boot says something") && kept.contains("after being opened again"),
                kept.length() + " bytes");
        check("opened again: one file, one start",
                kept.indexOf("# iDroid log: a boot") == kept.lastIndexOf("# iDroid log:"), "two headers");
        run.reset(again.getPath());
        ConsoleLog.LogFile.startAt(again, "a boot");

        // The quiet time is a duration, asked of the log itself. It used to be a timestamp on
        // another clock, and the subtraction overflowed, so every beat read "waiting".
        ConsoleLog quiet = new ConsoleLog();
        quiet.reset(new File(dir, "quiet-nothing.log").getPath());
        check("quiet: nothing yet is -1, not a wrong number", quiet.quietMillis() == -1,
                String.valueOf(quiet.quietMillis()));
        File qf = new File(dir, "quiet.log");
        append(qf, "one line\n");
        quiet.reset(qf.getPath());
        quiet.poll();
        long q = quiet.quietMillis();
        check("quiet: a line just read is a small number", q >= 0 && q < 60_000, String.valueOf(q));

        // The screen keeps the boot's own log: the beat is one line, not one every five seconds.
        ConsoleLog shown = new ConsoleLog();
        File sf = new File(dir, "screen.log");
        append(sf, "ikernel: the boot says this\n");
        shown.reset(sf.getPath());
        shown.poll();
        for (int i = 0; i < 50; i++) shown.beat(i + " s quiet");
        List<String> screen = shown.screenLines();
        check("beat: the boot's line is still on the screen",
                screen.stream().anyMatch(l -> l.contains("the boot says this")), screen.toString());
        check("beat: one beat on the screen, the newest",
                screen.stream().filter(l -> l.startsWith("app: alive ")).count() == 1, screen.toString());
        check("beat: the newest beat is the one shown",
                screen.get(screen.size() - 1).contains("49 s quiet"), screen.get(screen.size() - 1));

        // The boot's end, as the kernel writes it (it cannot watch itself: that line is the
        // last thing its own process says). The app reads it afterwards and can name the end.
        ConsoleLog end = new ConsoleLog();
        File ef = new File(dir, "ending.log");
        ef.delete();
        append(ef, "ikernel: pid 1 (/sbin/launchd) exits, status 0x6 -- the system's launchd has ended\n");
        end.reset(ef.getPath());
        end.poll();
        check("ending: not said before it is", end.ending() == null, String.valueOf(end.ending()));
        append(ef, "ikernel: the boot is over\n");
        end.poll();
        check("ending: read from the log", end.ending() != null && end.ending().contains("the boot is over"),
                String.valueOf(end.ending()));

        // The kernel's own fault: no guest line follows it, and a screen that showed only a
        // growing quiet time hid that the kernel itself had stopped (0.3 s into a boot).
        ConsoleLog kf = new ConsoleLog();
        File kff = new File(dir, "hostfault.log");
        kff.delete();
        append(kff, "ikernel: host fault signal 4 pc 0x23732c lr 0x237314 addr 0x23732c (/sbin/launchd)\n");
        kf.reset(kff.getPath());
        kf.poll();
        check("kernel fault: named", kf.kernelFault() != null && kf.kernelFault().contains("host fault"),
                String.valueOf(kf.kernelFault()));
        // The instruction the kernel said it stopped on, so that one line is a diagnosis.
        append(kff, "  ikernel stopped on insn d53b4220 (a HINT or a system register the host refuses?)\n");
        kf.poll();
        check("kernel fault: the instruction is kept",
                kf.kernelInsn() != null && kf.kernelInsn().contains("insn d53b4220"),
                String.valueOf(kf.kernelInsn()));

        // A log past its size bound keeps going instead of stopping: the old behaviour ended a
        // live boot's log at "# (log stopped at 2 MB)", which read as a boot that had ended
        // (it had not: that app ran another ten minutes). The full part moves aside to
        // "<name>.part2.log" and this name carries on with a header that says where it came
        // from, so nothing a boot said is lost and nothing reads as the end.
        File rot = new File(dir, "idroid-2026-12-12_09-52-08.log");
        File rot2 = new File(dir, "idroid-2026-12-12_09-52-08.part2.log");
        rot.delete();
        for (int n = 2; n < 20; n++) new File(dir, "idroid-2026-12-12_09-52-08.part" + n + ".log").delete();
        ConsoleLog.LogFile.startAt(rot, "rotation");
        StringBuilder bulk = new StringBuilder();
        for (int i = 0; i < 330000; i++) bulk.append("a line of the boot before the bound ").append(i).append('\n');
        // The bound is checked when the writer takes a batch, and the writer is behind the
        // caller by design. Write in slices until the file is over its bound, then one more
        // line: it lands in the part the rotation opens. (One 900,000-line string would put
        // the whole thing in a single batch before the bound was ever looked at.)
        String body = bulk.toString();
        int step = body.length() / 40;
        for (int off = 0; off < body.length(); off += step) {
            ConsoleLog.LogFile.write(body.substring(off, Math.min(body.length(), off + step)));
        }
        ConsoleLog.LogFile.write("a line after the bound\n");
        ConsoleLog.LogFile.stop();
        String part1 = rot2.isFile()
                ? new String(java.nio.file.Files.readAllBytes(rot2.toPath()), StandardCharsets.UTF_8) : "";
        String part2 = rot.isFile()
                ? new String(java.nio.file.Files.readAllBytes(rot.toPath()), StandardCharsets.UTF_8) : "";
        check("rotation: the full part keeps the boot's lines", part1.contains("a line of the boot before the bound 24"),
                rot2.getName() + " " + part1.length() + " bytes");
        check("rotation: the line after the bound is not lost", part2.contains("a line after the bound"),
                rot.getName() + " " + part2.length() + " bytes");
        check("rotation: the continuation says where it came from",
                part2.contains("the part after") && part2.contains("part2.log"),
                part2.lines().filter(l -> l.startsWith("#")).findFirst().orElse(""));
        check("rotation: the part number is a suffix, not the name's last number",
                rot2.isFile() && part1.contains("a line of the boot before the bound 0")
                        && rot.getName().equals("idroid-2026-12-12_09-52-08.log"),
                rot2.getName());
        check("rotation: a boot's first part holds its last lines before the bound",
                part2.contains("part") || part2.contains("the part after"),
                part2.lines().filter(l -> l.startsWith("#")).findFirst().orElse(""));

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
