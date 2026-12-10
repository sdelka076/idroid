package main

import (
	"fmt"
	"io"
	"os"
	"sync"
	"time"
)

// Progress protocol on stdout, one line at a time, for the app to show:
//
//	step NAME            a step begins ("done" ends them)
//	progress WRITTEN WHICH
//	                     how far the step is: WRITTEN is the number of units it has
//	                     written, in the app's units, and WHICH names what those units
//	                     count (bytes, files, items). WHICH is always there, because the
//	                     unpacking reports both a count of files and a count of bytes, and
//	                     an app must never have to guess which number it was given: that
//	                     guess (the count of files read as bytes) is what once made the
//	                     install show 0 % for a whole step.
//	heartbeat STEP WRITTEN FILES IDLE
//	                     still alive: STEP is the step under way, FILES the files unpacked
//	                     so far, IDLE the whole seconds since WRITTEN last changed. A step
//	                     that writes no progress for a while (newfs_apfs in "data", a key
//	                     fetch waiting on the network) still says that it is there, and one
//	                     that is not there at all says so by going quiet.
//	error TEXT           why it stops (also on stderr; the exit status is 1)
//
// Nothing here writes to the log except these lines: on a phone the log is a file in the
// app's data directory, and an install must not fill it.

// stdout is where the protocol goes: os.Stdout, and a buffer in the tests.
var stdout io.Writer = os.Stdout

var (
	outMu   sync.Mutex
	written int64     // the step's units written so far
	movedAt = time.Now() // when written last changed
	stepNow string      // the step under way, for the heartbeat
)

// progressLine writes one protocol line; the extractor's ticker, the steps and the
// heartbeat write from different goroutines.
func progressLine(format string, args ...any) {
	outMu.Lock()
	fmt.Fprintf(stdout, format+"\n", args...)
	outMu.Unlock()
}

// report says how far the step is, in the units the app counts for it, and remembers when it
// last moved (the heartbeat's IDLE). The unpacking counts bytes: a count of files is not a
// measure of how much of the volume is there.
func report(units int64, which string) {
	if which != "bytes" {
		units = 0
	}
	outMu.Lock()
	if units != written {
		written = units
		movedAt = time.Now()
	}
	outMu.Unlock()
	progressLine("progress %d %s", units, which)
}

func step(name string) {
	outMu.Lock()
	stepNow = name
	written = 0
	movedAt = time.Now()
	outMu.Unlock()
	progressLine("step %s", name)
}

// progressBytes is the unpacking's: it reports files and bytes, and the app counts bytes.
func progressBytes(files, bytes int64) {
	_ = files
	report(bytes, "bytes")
}

// filesWritten is the unpacking's count of files so far, for the heartbeat (it is the
// extractor's, while one is running).
var filesWritten func() int64

// startHeartbeat writes a heartbeat every interval until the returned func is called. It is
// a goroutine of its own so that a step waiting on the network, or on newfs_apfs, is still
// seen to be alive.
func startHeartbeat(interval time.Duration) (stop func()) {
	done := make(chan struct{})
	finished := make(chan struct{})
	go func() {
		defer close(finished)
		t := time.NewTicker(interval)
		defer t.Stop()
		for {
			select {
			case <-done:
				return
			case <-t.C:
				heartbeat()
			}
		}
	}()
	return func() {
		close(done)
		<-finished
	}
}

func heartbeat() {
	outMu.Lock()
	w, at, name := written, movedAt, stepNow
	outMu.Unlock()
	if name == "" {
		name = "start"
	}
	var files int64
	if filesWritten != nil {
		files = filesWritten()
	}
	progressLine("heartbeat %s %d %d %d", name, w, files, int64(time.Since(at)/time.Second))
}
