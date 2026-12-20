package main

import "net/http"

func HandleInterfaceStore(r *http.Request, st Store) {
	query := r.URL.Query().Get("q")
	st.Put(query)
}
