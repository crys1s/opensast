package main

import (
	"fmt"
	"net/http"
)

func forgotPassword(w http.ResponseWriter, r *http.Request) {
	resetLink := fmt.Sprintf("https://%s/reset?token=%s", r.Host, newToken()) // expect: SAST-RESET-001
	sendMail(r.FormValue("email"), resetLink)
}
