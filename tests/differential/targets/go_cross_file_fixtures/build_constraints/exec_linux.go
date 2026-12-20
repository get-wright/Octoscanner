//go:build linux

package main

import "os/exec"

func runPlatformCommand(cmd string) {
	_ = exec.Command("sh", "-c", cmd).Run()
}
