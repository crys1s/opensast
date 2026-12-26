package a

import (
	"net/http"
	"os/exec"
	"regexp"
)

var nameRe = regexp.MustCompile(`[a-z0-9_]+`)

func validName(s string) bool { return nameRe.MatchString(s) }

func h(w http.ResponseWriter, r *http.Request) {
	n := r.URL.Query().Get("n")
	if !validName(n) {
		return
	}
	exec.Command("sh", "-c", "ls "+n).Run() // expect: SAST-CMDI-001
}
