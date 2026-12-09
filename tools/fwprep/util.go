package main

import "time"

func tick() <-chan time.Time { return time.After(time.Second) }
