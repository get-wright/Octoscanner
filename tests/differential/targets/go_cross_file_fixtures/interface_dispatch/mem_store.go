package main

type memStore struct {
	last string
}

func (m *memStore) Put(query string) {
	m.last = query
}
