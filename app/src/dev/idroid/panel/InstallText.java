package dev.idroid.panel;

import android.content.Context;

import java.util.Locale;

/**
 * What the guide and the notification say about the install, from the one model
 * (InstallProgress) so that the two cannot disagree: the percentage, the step, the estimate
 * and — when a step stops moving — that it is still there, or that it is not.
 */
final class InstallText {
    private InstallText() { }

    /** Thousandths of the whole for a bar, and whether it is real progress (not "starting"). */
    static int permille() {
        return status().done <= 0 ? 0 : (int) Math.max(1, Math.min(1000, status().done * 1000 / FirmwareInstall.TOTAL));
    }

    /** "12 %" of what the install has done: a byte of it is 1 %, never 0 % once it has done any. */
    static String percent() {
        long d = status().done;
        if (d <= 0) return "0 %";
        long p = Math.max(1, Math.min(100, d * 100 / FirmwareInstall.TOTAL));
        return p + " %";
    }

    /**
     * The install in a line: the step and the percentage, then either the estimate (only
     * while a rate is honest), or how long the step has been waiting, or that fwprep has
     * stopped talking. The last two are what a user needs to tell a slow install from one
     * that will never finish, and what a bug report needs to say.
     */
    static String summary(Context c) {
        FirmwareInstall.Status s = status();
        if (s.phase == FirmwareInstall.Phase.FAILED)
            return c.getString(R.string.install_failed_short, s.error == null ? "?" : s.error);
        if (s.phase == FirmwareInstall.Phase.DONE) return c.getString(R.string.firmware_installed);
        StringBuilder b = new StringBuilder(SetupActivity.installStep(c)).append(" · ").append(percent());
        long now = System.nanoTime();
        if (silent(now)) {
            b.append(" · ").append(c.getString(R.string.install_stalled));
            return b.toString();
        }
        long eta = etaSeconds(now);
        if (eta > 0) {
            b.append(" · ").append(c.getString(R.string.time_left, Setup.duration(c, eta)));
        } else if (idle(now)) {
            b.append(" · ").append(c.getString(R.string.install_waiting, idleSeconds(now)));
        }
        return b.toString();
    }

    /** The step's own numbers, below the bar ("3.2 GB / 7.0 GB, 4 workers' worth of files"). */
    static String detail(Context c) {
        FirmwareInstall.Status s = status();
        if (s.phase == FirmwareInstall.Phase.FAILED)
            return s.error == null ? "" : s.error;
        StringBuilder b = new StringBuilder();
        if (s.step < 0) return c.getString(R.string.install_keep_open);
        if (s.stepTotal > 0 && s.stepBytes > 0)
            b.append(Setup.bytes(s.stepBytes)).append(" / ").append(Setup.bytes(s.stepTotal));
        if (s.files > 0) b.append(b.length() > 0 ? " · " : "").append(c.getString(R.string.install_files, s.files));
        if (silent(System.nanoTime())) b.append(b.length() > 0 ? " · " : "").append(c.getString(R.string.install_stalled_hint));
        return b.toString();
    }

    /**
     * The bar's own position, in thousandths: 0 before anything, the model's permille after
     * it, and the model's permille is never 0 once the install has written a byte.
     */
    static int bar() {
        FirmwareInstall.Status s = status();
        if (s.phase == FirmwareInstall.Phase.DONE) return 1000;
        return permille();
    }

    private static FirmwareInstall.Status status() {
        return FirmwareInstall.status;
    }

    private static long etaSeconds(long now) {
        FirmwareInstall.Status s = status();
        double r = s.rate;
        // A rate measured before the step stopped is not a rate now: the percentage stands
        // alone until something moves again (and then the estimate comes back).
        if (r <= 0 || s.done <= 0 || idleSeconds(now) >= InstallProgress.IDLE_SECONDS) return -1;
        long left = FirmwareInstall.TOTAL - s.done;
        if (left <= 0) return 0;
        double secs = left / r;
        // An estimate of more than a week is not an estimate (a rate measured over a step
        // that has hardly begun, or a phone that is thrashing): the percentage stands alone.
        if (secs > InstallProgress.MAX_ETA_SECONDS) return -1;
        return (long) secs;
    }

    private static long idleSeconds(long now) {
        FirmwareInstall.Status s = status();
        // fwprep's heartbeat counts the seconds since the step last moved; without one, this
        // process counts them: either says the install is waiting, not gone.
        if (s.idle >= 0) return s.idle;
        if (s.lastLine <= 0) return 0;
        return (now - s.lastLine) / 1_000_000_000L;
    }

    private static boolean idle(long now) {
        return idleSeconds(now) >= InstallProgress.IDLE_SECONDS;
    }

    private static boolean silent(long now) {
        FirmwareInstall.Status s = status();
        return s.lastLine > 0 && (now - s.lastLine) / 1_000_000_000L >= InstallProgress.SILENCE_SECONDS
                && s.phase == FirmwareInstall.Phase.RUNNING;
    }

    /** A line for a bug report: what files/install.log says, without the user copying a file. */
    static String diagnostic() {
        return String.format(Locale.ROOT, "%s · %s · %s", status().phase, status().step < 0 ? "start" : FirmwareInstall.STEPS[status().step],
                "done=" + status().done);
    }
}
