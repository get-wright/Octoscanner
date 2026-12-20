package main

import (
	"example.com/octo/pointer_and_goroutine/req"
	"net/http"
)

func HandlePointerAndGoroutine(r *http.Request) {
	var h req.Holder
	h.SetCmd(r.URL.Query().Get("cmd"))
	h.Safe = "ls"
	go runWorker(h.Cmd)
	runWorker(h.Safe)
}
