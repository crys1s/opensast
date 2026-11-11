package main

import (
	"crypto/sha256"
	"database/sql"
	"html"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
)

var db *sql.DB

func handler(w http.ResponseWriter, r *http.Request) {
	id, _ := strconv.Atoi(r.URL.Query().Get("id"))
	db.Query("SELECT * FROM users WHERE id = $1", id)
	name := html.EscapeString(r.FormValue("name"))
	w.Write([]byte(name))
	file := filepath.Base(r.FormValue("file"))
	os.ReadFile(filepath.Join("/srv", file))
	_ = sha256.Sum256([]byte("x"))
}
