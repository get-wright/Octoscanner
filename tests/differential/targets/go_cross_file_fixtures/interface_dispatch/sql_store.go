package main

import "database/sql"

type sqlStore struct {
	db *sql.DB
}

func (s *sqlStore) Put(query string) {
	_, _ = s.db.Exec(query)
}
