//go:build !linux

package main

import "runtime"

func kernelRelease() string {
	return runtime.GOOS
}

func fsUsage(string) (totalGiB, usedPct float64, inodeUsed, inodeTotal uint64, ok bool) {
	return 0, 0, 0, 0, false
}
