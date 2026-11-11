// Intentionally vulnerable Go service used to check CWE coverage. Do not deploy.
package main

import (
	"crypto/rsa"
	"crypto/tls"
	"database/sql"
	"fmt"
	"io"
	"log"
	"math/rand"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"unsafe"

	"github.com/antchfx/xmlquery"
	"github.com/go-ldap/ldap/v3"
	"golang.org/x/crypto/bcrypt"
	"golang.org/x/crypto/ssh"
)

var db *sql.DB

const dbPassword = "Sup3rS3cretPassw0rd!" // CWE-798

func search(w http.ResponseWriter, r *http.Request) {
	name := r.FormValue("name")
	rows, _ := db.Query("SELECT * FROM users WHERE name = '" + name + "'") // CWE-89
	_ = rows
	fmt.Fprintf(w, "<p>Hello %s</p>", name) // CWE-79
	log.Printf("search for %s", name)       // CWE-117
}

func files(w http.ResponseWriter, r *http.Request) {
	p := r.URL.Query().Get("file")
	data, _ := os.ReadFile(filepath.Join("/srv/data", p)) // CWE-22, CWE-73
	w.Write([]byte("ok"))
	_ = data
	f, _ := os.Create(filepath.Join(os.TempDir(), "report.txt")) // CWE-377
	f.Close()
	os.WriteFile("/srv/out.txt", data, 0777) // CWE-732
}

func run(w http.ResponseWriter, r *http.Request) {
	host := r.FormValue("host")
	out, _ := exec.Command("ping", "-c", "1", host).Output() // CWE-78
	_ = out
}

func fetch(w http.ResponseWriter, r *http.Request) {
	target := r.FormValue("url")
	resp, _ := http.Get(target) // CWE-918
	_ = resp
	http.Redirect(w, r, r.FormValue("next"), http.StatusFound) // CWE-601
	w.Header().Set("X-Name", r.FormValue("name"))             // CWE-113
}

func directory(w http.ResponseWriter, r *http.Request) {
	user := r.FormValue("user")
	filter := "(uid=" + user + ")"
	req := ldap.NewSearchRequest("dc=example,dc=com", ldap.ScopeWholeSubtree, ldap.NeverDerefAliases, 0, 0, false, filter, nil, nil) // CWE-90
	_ = req
	q := "//user[name='" + user + "']"
	nodes := xmlquery.Find(doc, q) // CWE-643
	_ = nodes
}

func validate(w http.ResponseWriter, r *http.Request) {
	ok, _ := regexp.MatchString(`[a-z]+`, r.FormValue("id")) // CWE-20
	_ = ok
	isAdmin := r.FormValue("is_admin") // CWE-472
	_ = isAdmin
	body, _ := io.ReadAll(r.Body) // CWE-400
	_ = body
}

func upload(w http.ResponseWriter, r *http.Request) {
	_, hdr, _ := r.FormFile("file")
	dst, _ := os.Create(filepath.Join("/srv/uploads", hdr.Filename)) // CWE-434
	dst.Close()
}

func login(w http.ResponseWriter, r *http.Request) {
	password := r.FormValue("password") // CWE-244
	hash, _ := bcrypt.GenerateFromPassword([]byte(password), 4) // CWE-916
	_ = hash
	sessionToken := rand.Intn(1000000) // CWE-338
	_ = sessionToken
}

func crypto() {
	key, _ := rsa.GenerateKey(nil, 1024) // CWE-326
	_ = key
	tr := &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}} // CWE-295
	_ = tr
	cfg := &ssh.ClientConfig{HostKeyCallback: ssh.InsecureIgnoreHostKey()} // CWE-322
	_ = cfg
	resp, _ := http.Get("http://api.example.com/v1/data") // CWE-319
	_ = resp
	var x int
	p := unsafe.Pointer(&x) // CWE-676
	_ = p
}

func main() {
	http.HandleFunc("/search", search)
	log.Fatal(http.ListenAndServe("0.0.0.0:8080", nil)) // CWE-1327
}
