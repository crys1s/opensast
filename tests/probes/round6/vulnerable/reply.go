package main

import (
	"fmt"
	"net/http"
)

func page(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "text/html")
	fmt.Fprintf(w, "Hello %s", r.URL.Query().Get("name")) // expect: SAST-XSS-001
}

func bare(w http.ResponseWriter, r *http.Request) {
	fmt.Fprintf(w, "%s", r.URL.Query().Get("name")) // expect: SAST-XSS-001
}

func tag(w http.ResponseWriter, r *http.Request) {
	fmt.Fprintf(w, "<p>%s</p>", r.URL.Query().Get("name")) // expect: SAST-XSS-001
}

func table(w http.ResponseWriter, r *http.Request) {
	fmt.Fprintf(w, "<table>")
	row(w, r)
}

func row(w http.ResponseWriter, r *http.Request) {
	fmt.Fprintf(w, "Name: %s", r.URL.Query().Get("name")) // expect: SAST-XSS-001
}

func main() {
	http.HandleFunc("/page", page)
	http.HandleFunc("/bare", bare)
	http.HandleFunc("/tag", tag)
	http.HandleFunc("/table", table)
}
