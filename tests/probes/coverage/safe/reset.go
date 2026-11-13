package main

import (
	"fmt"
	"net/http"
	"os"
)

func forgotPassword(w http.ResponseWriter, r *http.Request) {
	resetLink := fmt.Sprintf("%s/reset?token=%s", os.Getenv("PUBLIC_URL"), newToken())
	sendMail(r.FormValue("email"), resetLink)
}
