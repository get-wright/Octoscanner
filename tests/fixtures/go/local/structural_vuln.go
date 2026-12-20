package local

import (
	"crypto/md5"
	"os/exec"
)

func StructuralWeakHash(data []byte) {
	_ = md5.New()
	_ = md5.Sum(data)
}

func StructuralShellExec(userCmd string) {
	_ = exec.Command("sh", "-c", userCmd)
}
