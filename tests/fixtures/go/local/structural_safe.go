package local

import (
	"crypto/sha256"
	"os/exec"
)

func StructuralSafeHash(data []byte) {
	_ = sha256.New()
	_ = sha256.Sum256(data)
}

func StructuralSafeShellExec() {
	_ = exec.Command("sh", "-c", "echo ok")
}
