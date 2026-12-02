package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"log/slog"
	"net/http"
	"time"
)

var mailClient = &http.Client{Timeout: 10 * time.Second}

func hashToken(t string) string {
	sum := sha256.Sum256([]byte(t))
	return hex.EncodeToString(sum[:])
}

func (a *app) mailResetLink(email, code string) {
	body, _ := json.Marshal(map[string]string{"From": "no-reply@loandesk.example", "To": email,
		"Subject": "Reset your password", "TextBody": "Reset link: https://loandesk.example/reset?code=" + code})
	req, _ := http.NewRequest("POST", "https://api.postmarkapp.com/email", bytes.NewReader(body))
	req.Header.Set("X-Postmark-Server-Token", a.cfg.postmarkToken)
	req.Header.Set("Content-Type", "application/json")
	resp, err := mailClient.Do(req)
	if err != nil {
		slog.Error("reset mail failed", "err", err)
		return
	}
	resp.Body.Close()
}
