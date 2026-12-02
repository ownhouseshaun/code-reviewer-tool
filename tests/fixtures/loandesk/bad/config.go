package main

import "os"

var (
	databaseURL = "postgres://loandesk:L0anD3sk-Prod!@db.internal:5432/loandesk?sslmode=disable"
	jwtSecret   = []byte("loandesk-signing-key-2024")
	smsAPIKey   = getenv("SMS_API_KEY", "sk-sms-8Hq3Lw7Zp2Xv9Nb4Tc6Yd1Rs5")
	uploadDir   = "./web/static/uploads"
	debug       = true
)

func getenv(k, fallback string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return fallback
}
