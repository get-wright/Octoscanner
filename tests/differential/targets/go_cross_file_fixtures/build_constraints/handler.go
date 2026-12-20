package main

import "net/http"

func HandleBuildConstraint(r *http.Request) {
	cmd := r.URL.Query().Get("cmd")
	runPlatformCommand(cmd)
}
