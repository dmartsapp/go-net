//go:build !linux

package multipath

// systemRoot is empty: only Linux has a sysfs to read.
const systemRoot = ""
