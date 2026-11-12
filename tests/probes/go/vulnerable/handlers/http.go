package handlers

import (
	"database/sql"
	"fmt"
	"html/template"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"

	"example.com/app/store"
)

var db *sql.DB

func Search(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query().Get("q")
	rows, _ := db.Query("SELECT * FROM items WHERE name = '" + q + "'") // expect: SAST-SQLI-001
	defer rows.Close()
	fmt.Fprintf(w, "<h1>%s</h1>", q) // expect: SAST-XSS-001
}

func Lookup(w http.ResponseWriter, r *http.Request) {
	st := store.New(db)
	st.Find(r.FormValue("name"))
}

func Page(w http.ResponseWriter, r *http.Request) {
	msg := template.HTML(r.FormValue("m")) // expect: SAST-XSS-001
	_ = msg
}

func Ping(w http.ResponseWriter, r *http.Request) {
	host := r.FormValue("host")
	exec.Command("sh", "-c", "ping -c1 "+host).Run() // expect: SAST-CMDI-001
}

func Download(w http.ResponseWriter, r *http.Request) {
	name := r.URL.Query().Get("f")
	data, _ := os.ReadFile(filepath.Join("/srv/files", name)) // expect: SAST-PATH-001
	_ = data
}

func Proxy(w http.ResponseWriter, r *http.Request) {
	target := r.Header.Get("X-Target")
	http.Get(target)                                             // expect: SAST-SSRF-001
	http.Redirect(w, r, r.FormValue("next"), http.StatusFound) // expect: SAST-REDIR-001
}

func Routes(mux *http.ServeMux) {
	mux.HandleFunc("/inline", func(w http.ResponseWriter, r *http.Request) {
		id := r.FormValue("id")
		db.Exec("DELETE FROM items WHERE id = " + id) // expect: SAST-SQLI-001
	})
}
