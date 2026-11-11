package main

import (
	"crypto/md5"
	"crypto/tls"
	"database/sql"
	"fmt"
	"net/http"
	"os"
	"os/exec"
)

var db *sql.DB

func userHandler(w http.ResponseWriter, r *http.Request) {
	id := r.URL.Query().Get("id")
	rows, _ := db.Query(fmt.Sprintf("SELECT * FROM users WHERE id = '%s'", id))
	defer rows.Close()
	fmt.Fprintf(w, "<p>%s</p>", id)
}

func safeHandler(w http.ResponseWriter, r *http.Request) {
	id := r.URL.Query().Get("id")
	db.Query("SELECT * FROM users WHERE id = $1", id)
}

func runHandler(w http.ResponseWriter, r *http.Request) {
	name := r.FormValue("name")
	out, _ := exec.Command("sh", "-c", "ls "+name).Output()
	w.Write(out)
	data, _ := os.ReadFile("/srv/" + name)
	w.Write(data)
	http.Redirect(w, r, r.FormValue("next"), http.StatusFound)
}

func fetch(w http.ResponseWriter, r *http.Request) {
	url := r.FormValue("url")
	resp, _ := http.Get(url)
	defer resp.Body.Close()
}

func weak() {
	h := md5.Sum([]byte("x"))
	_ = h
	_ = &tls.Config{InsecureSkipVerify: true}
}
