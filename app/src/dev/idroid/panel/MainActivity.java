package dev.idroid.panel;

import android.app.Activity;
import android.os.Bundle;
import android.view.KeyEvent;
import android.view.WindowInsets;
import android.view.WindowInsetsController;
import android.view.WindowManager;
import android.window.BackEvent;
import android.window.OnBackAnimationCallback;
import android.window.OnBackInvokedDispatcher;

/**
 * The iPhone that runs on this device: boots it (Kernel) and shows its screen, on the whole
 * of this one's, with its sound. The Android volume keys are the phone's volume keys; there
 * is no side button (iOS is set not to lock: tools/fwprep/data.go).
 */
public final class MainActivity extends Activity {
    private PanelLink link;
    private AudioLink sound;
    private PanelView panel;
    private HomeReady homeReady;

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        if (Setup.needed(this)) {  // a device not set up yet: the guide first
            startActivity(new android.content.Intent(this, SetupActivity.class));
            finish();
            return;
        }
        getWindow().addFlags(WindowManager.LayoutParams.FLAG_KEEP_SCREEN_ON);
        // The whole screen, under the system bars (hidden, onWindowFocusChanged) and around
        // a camera cutout, as the phone's own panel goes around its.
        WindowManager.LayoutParams attrs = getWindow().getAttributes();
        attrs.layoutInDisplayCutoutMode = WindowManager.LayoutParams.LAYOUT_IN_DISPLAY_CUTOUT_MODE_SHORT_EDGES;
        getWindow().setAttributes(attrs);
        if (android.os.Build.VERSION.SDK_INT >= 30) getWindow().setDecorFitsSystemWindows(false);

        panel = new PanelView(this);
        link = new PanelLink(panel);
        panel.setLink(link);
        homeReady = new HomeReady(this, panel);
        setContentView(panel);
        if (android.os.Build.VERSION.SDK_INT >= 34) followBackGestures();
        else if (android.os.Build.VERSION.SDK_INT >= 33) takeBack();
        if (savedInstanceState == null) Installer.handle(this, getIntent());  // IPA files (InstallActivity)
        // The screen's log: what ikernel and the boot say, where a phone user can read it.
        // A long press asks whether to show it and whether to keep it over iOS's picture.
        panel.setOnLongClickListener(v -> {
            askAboutConsole();
            return true;
        });
        startWatchingTheLog();
    }

    /** One log file and one count for this app process, however many times the activity is made. */
    private static java.io.File runLog;

    /**
     * Whether this process's log file has been opened and headed. It is opened in onCreate
     * (the console has to read the file from the activity's first line), but the heading of a
     * boot belongs to the boot: an activity made again -- out of the app and back in, a rotation
     * -- is the same boot, and writing "iDroid log: boot" a second time into the same file put
     * two headings at the top of the 14:27 boot's log. The heading is written once, when the
     * file is made.
     */
    private static boolean logHeading;
    

    /** What is over the panel when the picture is not there, and on request (PanelView). */
    private void startWatchingTheLog() {
        PanelView.console.reset(fwprepLogPath());
        // The same lines in a file a person can reach: the app's own directory is closed to
        // every file manager and to a cable (Android). Its path is the first line below.
        java.io.File log = ConsoleLog.LogFile.startAt(logFile(), logHeading ? null : "boot");
        logHeading = true;
        PanelView.console.note("Android " + android.os.Build.VERSION.RELEASE + " · " + android.os.Build.MANUFACTURER
                + " " + android.os.Build.MODEL);
        PanelView.console.note(log != null
                ? "log file: " + log.getAbsolutePath()
                : "no place for a log file: only this screen has the log");
        for (Components.Part part : Components.parts(this))
            if (!part.present) PanelView.console.note("this build has no " + part.name + ": " + part.detail);
        Components.Signature sig = Components.signature(this);
        if (sig != null) PanelView.console.note("signed " + sig.sha256.substring(0, 16).toLowerCase(java.util.Locale.ROOT));
        PanelView.console.note("build " + Components.build(this));
        final android.os.Handler h = new android.os.Handler(android.os.Looper.getMainLooper());
        h.post(new Runnable() {
            @Override
            public void run() {
                if (isFinishing()) return;
                // Nothing is read or said while the app is in the background: a beat every
                // five seconds for hours is a log file full of beats and no boot.
                if (started) {
                    if (PanelView.console.poll()) panel.invalidate();
                    heartbeat(h, this);
                }
                h.postDelayed(this, 1000);
            }
        });
    }

    /**
     * A line every few seconds whether or not ikernel said anything: a boot that stops saying
     * anything is what a hung screen looks like from the inside, and a file that just ends
     * cannot be told from a file that was cut. This one says how long it has been quiet.
     */
    private void heartbeat(android.os.Handler h, Runnable again) {
        long now = android.os.SystemClock.elapsedRealtime();
        if (now - lastBeat < 5000) return;
        lastBeat = now;
        // The quiet time is ConsoleLog's own clock, asked as a duration: the two nanos clocks
        // were subtracted from each other once, and every beat said "waiting".
        long quiet = PanelView.console.quietMillis();
        // The watchdog that can work: the kernel's own thread was in the guest it watched, so
        // it ended with the guest and never said a word (a log that sat "286 s quiet" with
        // every process dead, and no line about it). Here the app is what survives, so it says
        // what the log's last words said: the boot is over, and this is why.
        String fault = PanelView.console.kernelFault();
        if (fault != null && !toldFault) {
            // Said once, in the file: a beat repeats the reason every five seconds (and the
            // panel shows the newest), but a reader scrolling the log wants it where it
            // happened, not four hundred times. The instruction goes with it.
            toldFault = true;
            String insn = PanelView.console.kernelInsn();
            PanelView.console.note("ikernel stopped in its own code; no guest ran this boot. "
                    + (insn != null ? insn : "its instruction was not reported")
                    + " (line above)");
        }
        String ending = PanelView.console.ending();
        PanelView.console.beat(quiet < 0 ? "nothing yet from the system"
                : fault != null ? "ikernel itself stopped, so no iOS this run: " + shorten(fault)
                : ending != null ? "the boot is over (" + seconds(quiet) + " silent): " + shorten(ending)
                : (quiet / 1000) + " s quiet");
    }

    private long lastBeat;

    private static String seconds(long ms) { return (ms / 1000) + " s"; }

    /** A log line as the panel can show it: the beat is one line, and it has to fit. */
    private static String shorten(String line) {
        return line.length() > 90 ? line.substring(0, 90) + "…" : line;
    }
    private volatile boolean started;   // onStart..onStop
    private boolean toldFault;          // the kernel's own stop, said once to the file

    /**
     * A long press: the two things a user asks of a stuck screen — "what is it doing" and
     * "get out of the way". Text, not icons: both are on the panel itself (R.string).
     */
    private void askAboutConsole() {
        boolean showing = panel.consoleWanted();
        new android.app.AlertDialog.Builder(this)
                .setTitle(getString(R.string.console_title))
                .setItems(new CharSequence[] {
                        getString(showing ? R.string.console_hide : R.string.console_show),
                        getString(R.string.console_restart),
                        getString(R.string.console_copy),
                        getString(R.string.console_share),
                }, (d, which) -> {
                    if (which == 0) {
                        if (showing) panel.hideConsole(); else panel.showConsole(true);
                    } else if (which == 1) {
                        Kernel.shutdown();  // the next onStart boots it again from the root
                        finish();
                        startActivity(getIntent());
                    } else if (which == 2) {
                        android.content.ClipboardManager cm = getSystemService(android.content.ClipboardManager.class);
                        StringBuilder all = new StringBuilder();
                        for (String line : PanelView.console.lines()) all.append(line).append('\n');
                        cm.setPrimaryClip(android.content.ClipData.newPlainText("iDroid log", all));
                        android.widget.Toast.makeText(this, R.string.console_copied, android.widget.Toast.LENGTH_SHORT).show();
                    } else {
                        shareLog();
                    }
                })
                .show();
    }

    /**
     * Where the log file goes: the app's Documents directory, which a file manager and a cable
     * can reach (Android/data/dev.idroid.panel/files/Documents), and the app's own directory
     * where there is no external storage. The screen shows the path it got.
     */
    private java.io.File logFile() {
        if (runLog != null) return runLog;   // this process's run keeps its file
        java.io.File dir = null;
        try {
            dir = getExternalFilesDir("Documents");   // no permission from Android 4.4 up
        } catch (RuntimeException ignored) {
            // no external storage this moment (a card unmounted): the app's own directory then
        }
        if (dir == null) dir = new java.io.File(getFilesDir(), "logs");
        if (!dir.isDirectory() && !dir.mkdirs())
            dir = new java.io.File(getFilesDir(), "");
        // A file per run, named for its start: the same file opened again emptied what was in
        // it (a boot that ran 523 s had 180 s of lines in its file). The old ones stay, up to
        // ten, so a log from before a restart is still there to send.
        java.text.SimpleDateFormat stamp =
                new java.text.SimpleDateFormat("yyyy-MM-dd_HH-mm-ss", java.util.Locale.ROOT);
        prune(dir, 10);
        runLog = new java.io.File(dir, "idroid-" + stamp.format(new java.util.Date()) + ".log");
        return runLog;
    }

    /** Keeps the newest `keep` log files: a phone is not a log server. */
    private static void prune(java.io.File dir, int keep) {
        java.io.File[] all = dir.listFiles();
        if (all == null) return;
        java.util.List<java.io.File> logs = new java.util.ArrayList<>();
        for (java.io.File f : all)
            if (f.isFile() && f.getName().startsWith("idroid-") && f.getName().endsWith(".log")) logs.add(f);
        if (logs.size() < keep) return;
        logs.sort((a, b) -> a.getName().compareTo(b.getName()));   // the stamp sorts as time
        for (int i = 0; i < logs.size() - keep + 1; i++) logs.get(i).delete();
    }

    /**
     * The log file, out to wherever the user wants it: a chat with themselves, a drive, mail.
     * The only way a file in this app's storage leaves the phone without a cable and adb.
     */
    private void shareLog() {
        java.io.File f = ConsoleLog.LogFile.current();
        if (f == null || !f.isFile()) {
            android.widget.Toast.makeText(this, R.string.console_no_file, android.widget.Toast.LENGTH_LONG).show();
            return;
        }
        // The app has no FileProvider and no androidx: what a share may attach has to be a
        // file:// URI this app reads, and the flags that let the receiving app read it.
        android.net.Uri uri = android.net.Uri.fromFile(f);
        android.content.Intent send = new android.content.Intent(android.content.Intent.ACTION_SEND)
                .setType("text/plain")
                .putExtra(android.content.Intent.EXTRA_SUBJECT, "iDroid log")
                .putExtra(android.content.Intent.EXTRA_STREAM, uri)
                .putExtra(android.content.Intent.EXTRA_TEXT, f.getAbsolutePath())
                .addFlags(android.content.Intent.FLAG_GRANT_READ_URI_PERMISSION);
        startActivity(android.content.Intent.createChooser(send, getString(R.string.console_share)));
    }

    /** ikernel's log (Kernel.boot writes it), which is what the console shows. */
    private String fwprepLogPath() {
        return new java.io.File(Kernel.home(this), "ikernel.log").getPath();
    }

    @Override
    protected void onNewIntent(android.content.Intent intent) {
        super.onNewIntent(intent);
        Installer.handle(this, intent);
    }

    /** A back with no gesture to follow: nothing on iOS; with no iOS on the panel, out of the app. */
    private void backWithoutGesture() {
        if (!panel.showsIos()) moveTaskToBack(true);
    }

    /**
     * Android's back gesture from the left edge is iOS's, as it happens: the system tells how
     * the finger moves from the moment it takes the gesture, and the panel's finger moves with
     * it (PanelView.backStart). One from the right edge (iOS has none there) and a back with
     * no gesture (the button, which gets onBackInvoked alone) are backWithoutGesture: nothing,
     * or with no iOS on the panel, out of the app.
     */
    @android.annotation.TargetApi(34)
    private void followBackGestures() {
        getOnBackInvokedDispatcher().registerOnBackInvokedCallback(OnBackInvokedDispatcher.PRIORITY_DEFAULT,
                new OnBackAnimationCallback() {
                    private boolean following;  // a gesture under way, which iOS takes

                    @Override
                    public void onBackStarted(BackEvent e) {
                        // iOS has no back from the right edge: that one ends in backWithoutGesture.
                        following = e.getSwipeEdge() != BackEvent.EDGE_RIGHT && panel.backStart(e.getTouchX(), e.getTouchY());
                    }

                    @Override
                    public void onBackProgressed(BackEvent e) {
                        if (following) panel.backMove(e.getTouchX(), e.getTouchY());
                    }

                    @Override
                    public void onBackCancelled() {
                        if (following) panel.backEnd(false);
                        following = false;
                    }

                    @Override
                    public void onBackInvoked() {
                        boolean wasFollowing = following;
                        following = false;
                        if (wasFollowing) panel.backEnd(true);
                        else backWithoutGesture();
                    }
                });
    }

    /** Android 13: back is a callback, with nothing of the gesture before its end. */
    @android.annotation.TargetApi(33)
    private void takeBack() {
        getOnBackInvokedDispatcher().registerOnBackInvokedCallback(OnBackInvokedDispatcher.PRIORITY_DEFAULT,
                this::backWithoutGesture);
    }

    @Override
    public boolean dispatchKeyEvent(KeyEvent e) {
        // Before Android 13 back is a key (from 13 on, onCreate's callback has it), with nothing
        // of the gesture before its end.
        if (e.getKeyCode() == KeyEvent.KEYCODE_BACK) {
            if (e.getAction() == KeyEvent.ACTION_UP && !e.isCanceled()) backWithoutGesture();
            return true;
        }
        int usage;
        switch (e.getKeyCode()) {
            case KeyEvent.KEYCODE_VOLUME_UP: usage = PanelLink.USAGE_VOLUME_UP; break;
            case KeyEvent.KEYCODE_VOLUME_DOWN: usage = PanelLink.USAGE_VOLUME_DOWN; break;
            default: return super.dispatchKeyEvent(e);
        }
        if (e.getRepeatCount() == 0 && (e.getAction() == KeyEvent.ACTION_DOWN || e.getAction() == KeyEvent.ACTION_UP))
            link.key(usage, e.getAction() == KeyEvent.ACTION_DOWN);
        return true;
    }

    @Override
    public void onWindowFocusChanged(boolean hasFocus) {
        super.onWindowFocusChanged(hasFocus);
        if (!hasFocus) return;
        WindowInsetsController c = getWindow().getInsetsController();
        if (c != null) {
            c.hide(WindowInsets.Type.systemBars());
            c.setSystemBarsBehavior(WindowInsetsController.BEHAVIOR_SHOW_TRANSIENT_BARS_BY_SWIPE);
        }
    }

    @Override
    protected void onStart() {
        super.onStart();
        started = true;
        final android.content.Context app = getApplicationContext();
        new Thread(() -> {  // (it looks for a running system over the network first)
            boolean first = Setup.firstBoot(app);  // before the boot: it makes what tells
            Kernel.State state = Kernel.boot(app);
            homeReady.start();  // after the boot: a new one has removed what the last said
            if (state == Kernel.State.FAILED)
                panel.setStatus(app.getString(R.string.status_failed), app.getString(R.string.status_failed_detail));
            else if (first)
                panel.setStatus(app.getString(R.string.status_first_boot), app.getString(R.string.status_first_boot_detail));
        }, "boot").start();
        link.start();
        sound = new AudioLink();
        sound.start();
    }

    @Override
    protected void onStop() {
        started = false;
        sound.stop();
        link.stop();
        homeReady.stop();
        link = new PanelLink(panel);
        panel.setLink(link);
        super.onStop();
    }
}
