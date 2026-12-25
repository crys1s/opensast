package names

import (
	"crypto/md5"
	"encoding/hex"
	"net/http"
)

func login(r *http.Request) bool {
	pass := Md5Sum(r.FormValue("password"))
	return check(r.FormValue("name"), pass)
}

func Md5Sum(text string) string {
	hasher := md5.New() // expect: SAST-CRYPTO-001
	hasher.Write([]byte(text))
	return hex.EncodeToString(hasher.Sum(nil))
}
