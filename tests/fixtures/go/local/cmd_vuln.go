package local

import (
	"html"
	"net/http"
	"os/exec"
)

func CmdDirect(r *http.Request) {
	cmd := r.URL.Query().Get("cmd")
	_ = exec.Command("sh", "-c", cmd).Run()
}

func CmdAppendAndVariadic(r *http.Request) {
	cmd := r.URL.Query().Get("cmd")
	args := []string{"-c"}
	args = append(args, cmd)
	_ = exec.Command("sh", args...).Run()
}

func CmdHtmlEscapeNotShellSanitizer(r *http.Request) {
	cmd := r.URL.Query().Get("cmd")
	escaped := html.EscapeString(cmd)
	_ = exec.Command("sh", "-c", escaped).Run()
}
