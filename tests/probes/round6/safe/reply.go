package main

import (
	"fmt"
	"net/http"
)

func plain(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	fmt.Fprintf(w, "%s", r.URL.Query().Get("name"))
}

func words(w http.ResponseWriter, r *http.Request) {
	fmt.Fprintf(w, "unknown name: %s", r.URL.Query().Get("name"))
}

func raw(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Write([]byte(r.URL.Query().Get("name")))
}

func dispatch(w http.ResponseWriter, r *http.Request) {
	if r.Method == "GET" {
		lookup(w, r)
	}
}

func lookup(w http.ResponseWriter, r *http.Request) {
	fmt.Fprintf(w, "Unable to find %s", r.URL.Path)
}

func main() {
	http.HandleFunc("/plain", plain)
	http.HandleFunc("/words", words)
	http.HandleFunc("/raw", raw)
	http.HandleFunc("/dispatch", dispatch)
}
