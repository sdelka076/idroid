package main

import (
	"bytes"
	"io"
	"strings"
	"testing"
	"time"
)

// capture runs f with stdout collected, so a test can read the protocol the app reads.
func capture(t *testing.T, f func()) string {
	t.Helper()
	var buf bytes.Buffer
	old := stdout
	stdout = &buf
	defer func() { stdout = old }()
	f()
	return buf.String()
}

// The unpacking names its units: an app reading "progress N bytes" cannot mistake the count
// of files for the count of bytes (which showed 0 % and an estimate of thousands of hours).
func TestProgressNamesBytes(t *testing.T) {
	out := capture(t, func() {
		progressBytes(9000, 3_500_000_000)
		progressBytes(9100, 3_600_000_000)
	})
	want := "progress 3500000000 bytes\nprogress 3600000000 bytes\n"
	if out != want {
		t.Fatalf("progress lines:\n got %q\nwant %q", out, want)
	}
	if strings.Contains(out, "9000 ") {
		t.Fatalf("the file count is read as progress: %q", out)
	}
}

// "progress N files" is a file count: the units distinguish it, and the byte total does not
// move because of it.
func TestReportUnitsAreHonest(t *testing.T) {
	out := capture(t, func() {
		report(12, "files")
		report(34, "items")
		report(56, "bytes")
	})
	if !strings.Contains(out, "progress 0 files") || !strings.Contains(out, "progress 0 items") {
		t.Fatalf("a unit that is not bytes is reported as 0:\n%s", out)
	}
	if !strings.Contains(out, "progress 56 bytes") {
		t.Fatalf("bytes are reported as written:\n%s", out)
	}
}

func TestStepAndHeartbeat(t *testing.T) {
	var buf bytes.Buffer
	old := stdout
	stdout = &buf
	defer func() { stdout = old }()
	step("system")
	progressBytes(10, 1<<20)
	heartbeat()
	lines := strings.Split(strings.TrimSpace(buf.String()), "\n")
	if lines[0] != "step system" {
		t.Fatalf("first line %q", lines[0])
	}
	if lines[1] != "progress 1048576 bytes" {
		t.Fatalf("second line %q", lines[1])
	}
	// heartbeat STEP WRITTEN FILES IDLE: the step, its bytes, the files, the seconds still.
	f := strings.Fields(lines[2])
	if len(f) != 5 || f[0] != "heartbeat" || f[1] != "system" || f[2] != "1048576" || f[4] != "0" {
		t.Fatalf("heartbeat %q", lines[2])
	}
}

// A step that writes nothing (newfs_apfs in "data") still says it is alive: IDLE grows and
// the app shows that it is waiting rather than showing a bar that is simply frozen.
func TestHeartbeatGrowsWhenIdle(t *testing.T) {
	if testing.Short() {
		t.Skip("waits a second")
	}
	var buf bytes.Buffer
	old := stdout
	stdout = &buf
	defer func() { stdout = old }()
	step("data")
	heartbeat()
	time.Sleep(1100 * time.Millisecond)
	heartbeat()
	lines := strings.Split(strings.TrimSpace(buf.String()), "\n")
	last := strings.Fields(lines[len(lines)-1])
	if len(last) != 5 || last[1] != "data" {
		t.Fatalf("heartbeat %q", lines[len(lines)-1])
	}
	if last[4] == "0" {
		t.Fatalf("idle did not grow: %q", lines[len(lines)-1])
	}
}

// The heartbeat stops with the install: nothing left writing to a pipe whose reader is gone.
func TestHeartbeatStops(t *testing.T) {
	var buf bytes.Buffer
	old := stdout
	stdout = &buf
	defer func() { stdout = old }()
	stop := startHeartbeat(10 * time.Millisecond)
	time.Sleep(30 * time.Millisecond)
	stop()
	after := buf.Len()
	time.Sleep(40 * time.Millisecond)
	if buf.Len() != after {
		t.Fatal("the heartbeat went on after stop")
	}
}

// filesWritten is the extractor's count of files, for the heartbeat's FILES field: the
// heartbeat asks it, and says nothing (0) when no extraction is running.
func TestFilesWrittenFeedsHeartbeat(t *testing.T) {
	before := filesWritten
	defer func() { filesWritten = before }()
	var buf bytes.Buffer
	old := stdout
	stdout = &buf
	defer func() { stdout = old }()
	filesWritten = func() int64 { return 7 }
	step("system")
	heartbeat()
	if f := strings.Fields(strings.TrimSpace(buf.String())); f[len(f)-2] != "7" {
		t.Fatalf("files not reported: %q", buf.String())
	}
	filesWritten = nil
	buf.Reset()
	heartbeat()
	if f := strings.Fields(strings.TrimSpace(buf.String())); f[len(f)-2] != "0" {
		t.Fatalf("no extraction: files should be 0: %q", buf.String())
	}
}

func TestStdoutIsAWriter(t *testing.T) {
	var w io.Writer = stdout
	if w == nil {
		t.Fatal("stdout")
	}
}
