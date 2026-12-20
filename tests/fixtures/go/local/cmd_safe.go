package local

import (
	"net/http"
	"os/exec"
)

func sanitizeCmd(s string) string {
	return s
}

func CmdConstant() {
	_ = exec.Command("echo", "hello").Run()
}

func CmdReassignedKill(r *http.Request) {
	cmd := r.URL.Query().Get("cmd")
	cmd = "status"
	_ = exec.Command("echo", cmd).Run()
}

func CmdSanitized(r *http.Request) {
	cmd := r.URL.Query().Get("cmd")
	safe := sanitizeCmd(cmd)
	_ = exec.Command("echo", safe).Run()
}
