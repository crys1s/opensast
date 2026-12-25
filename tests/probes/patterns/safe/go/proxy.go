package names

import "net/http"

func proxy(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("X-Forwarded-Proto", r.Header.Get("X-Forwarded-Proto"))
}
