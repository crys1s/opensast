package handlers

import (
	"database/sql"
	"fmt"
	"html"
	"html/template"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"

	"example.com/app/store"
)

var db *sql.DB

func Search(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query().Get("q")
	rows, _ := db.Query("SELECT * FROM items WHERE name = $1", q)
	defer rows.Close()
	fmt.Fprintf(w, "<h1>%s</h1>", html.EscapeString(q))
	fmt.Fprintf(os.Stdout, "searched for %s\n", q) // not the response
}

func Lookup(w http.ResponseWriter, r *http.Request) {
	st := store.New(db)
	st.Find(r.FormValue("name"))
}

func Page(w http.ResponseWriter, r *http.Request) {
	msg := template.HTML("<b>static</b>")
	_ = msg
}

func Sleep(w http.ResponseWriter, r *http.Request) {
	n, err := strconv.Atoi(r.FormValue("n"))
	if err != nil {
		return
	}
	exec.Command("sleep", strconv.Itoa(n)).Run()
}

func Download(w http.ResponseWriter, r *http.Request) {
	name := r.URL.Query().Get("f")
	data, _ := os.ReadFile(filepath.Join("/srv/files", filepath.Base(name)))
	_ = data
}

func Proxy(w http.ResponseWriter, r *http.Request) {
	id, _ := strconv.Atoi(r.Header.Get("X-Item"))
	http.Get("https://api.example.com/items/" + strconv.Itoa(id))
	http.Redirect(w, r, "/home", http.StatusFound)
}

func Routes(mux *http.ServeMux) {
	mux.HandleFunc("/inline", func(w http.ResponseWriter, r *http.Request) {
		id := r.FormValue("id")
		db.Exec("DELETE FROM items WHERE id = $1", id)
	})
}
