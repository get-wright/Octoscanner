package local

import (
	"net/http"
	"os"
)

func PathTraversal(r *http.Request) {
	name := r.URL.Query().Get("file")
	_, _ = os.ReadFile(name)
}
