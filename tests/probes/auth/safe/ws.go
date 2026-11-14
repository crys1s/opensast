package main

import (
	"net/http"

	"github.com/gorilla/websocket"
)

// The same Go code, done safely: nothing here may be reported
var upgrader = websocket.Upgrader{
	CheckOrigin: func(r *http.Request) bool { return r.Header.Get("Origin") == "https://app.example.com" },
}

func login(w http.ResponseWriter, token string) {
	http.SetCookie(w, &http.Cookie{
		Name:     "session_token",
		Value:    token,
		Secure:   true,
		HttpOnly: true,
	})
}
