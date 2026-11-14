package main

import (
	"net/http"

	"github.com/gorilla/websocket"
)

// WebSocket origin and session cookie (expect: lines must be reported)
var upgrader = websocket.Upgrader{
	CheckOrigin: func(r *http.Request) bool { return true }, // expect: SAST-WEB-001
}

func login(w http.ResponseWriter, token string) {
	http.SetCookie(w, &http.Cookie{                          // expect: SAST-CONF-004, SAST-CONF-007
		Name:  "session_token",
		Value: token,
	})
}
