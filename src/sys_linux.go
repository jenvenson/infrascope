//go:build linux

package main

import "syscall"

func kernelRelease() string {
	var u syscall.Utsname
	if syscall.Uname(&u) != nil {
		return ""
	}
	var kr []byte
	for _, v := range u.Release {
		if v == 0 {
			break
		}
		kr = append(kr, byte(v))
	}
	return string(kr)
}

func fsUsage(point string) (totalGiB, usedPct float64, inodeUsed, inodeTotal uint64, ok bool) {
	var st syscall.Statfs_t
	if syscall.Statfs(point, &st) != nil || st.Blocks == 0 {
		return 0, 0, 0, 0, false
	}
	totalGiB = float64(st.Blocks) * float64(st.Bsize) / 1073741824
	usedPct = 100 * float64(st.Blocks-st.Bfree) / float64(st.Blocks)
	return totalGiB, usedPct, st.Files - st.Ffree, st.Files, true
}
