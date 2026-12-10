package main

import "time"

// tick is how often the unpacking reports progress: often enough that a bar moves, seldom
// enough that writing a line does not cost the install time.
func tick() <-chan time.Time { return time.After(time.Second) }
