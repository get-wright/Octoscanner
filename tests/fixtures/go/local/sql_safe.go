package local

import (
	"database/sql"
	"net/http"
)

func SqlParameterized(db *sql.DB, r *http.Request) {
	id := r.URL.Query().Get("id")
	_, _ = db.Query("SELECT name FROM users WHERE id = ?", id)
}
