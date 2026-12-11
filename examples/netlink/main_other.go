//go:build !linux

// Command netlink shows the netlink module, which is Linux's: elsewhere it
// says so.
package main

import (
	"fmt"
	"os"
)

func main() {
	fmt.Fprintln(os.Stderr, "netlink: netlink is Linux's; this example runs there")
	os.Exit(1)
}
