package main

import (
	"example.com/octo/embedded_method/app"
	"net/http"
)

func HandleEmbedded(r *http.Request) {
	path := r.URL.Query().Get("path")
	svc := app.Service{}
	_, _ = svc.ReadPath(path)
}
