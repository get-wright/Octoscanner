package local

import (
	"database/sql"
	"net/http"
)

func SqlConcat(db *sql.DB, r *http.Request) {
	id := r.URL.Query().Get("id")
	query := "SELECT name FROM users WHERE id = " + id
	_, _ = db.Query(query)
}
