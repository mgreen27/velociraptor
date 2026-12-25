package main

import (
	"fmt"
	"time"
)

func main() {
	start := time.Now()
	last := start
	calls, steps := 0, 0
	low, high := time.Hour, time.Duration(0)
	for time.Since(start) < 2*time.Second {
		now := time.Now()
		calls++
		step := now.Sub(last)
		if step > 0 {
			steps++
			low = min(low, step)
			high = max(high, step)
			last = now
		}
	}
	fmt.Printf("clock: %d calls, %d steps, average step %v, min %v, max %v\n",
		calls, steps, 2*time.Second/time.Duration(steps), low, high)
}
