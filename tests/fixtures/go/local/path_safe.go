package local

import (
	"net/http"
	"os"
	"path/filepath"
)

func PathCleaned(r *http.Request) {
	name := r.URL.Query().Get("file")
	clean := filepath.Clean(name)
	_, _ = os.ReadFile(clean)
}
