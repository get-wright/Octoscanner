package main

import "os/exec"

func runWorker(cmd string) {
	_ = exec.Command("sh", "-c", cmd).Run()
}
