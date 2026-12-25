package names

import (
	"io"
	"math/rand"
	"net/http"
	"testing"
)

func TestOrder(t *testing.T) {
	r := rand.New(rand.NewSource(1))
	_ = r.Int()
	http.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		w.Write([]byte(r.URL.Query().Get("q")))
		_ = b
	})
}
