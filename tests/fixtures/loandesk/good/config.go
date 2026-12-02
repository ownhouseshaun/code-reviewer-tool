package main

import (
	"log"
	"os"
)

type config struct {
	databaseURL   string
	jwtSecret     []byte
	postmarkToken string
	uploadDir     string
}

func mustEnv(k string) string {
	v := os.Getenv(k)
	if v == "" {
		log.Fatalf("%s is not set", k)
	}
	return v
}

func loadConfig() config {
	return config{
		databaseURL:   mustEnv("DATABASE_URL"),
		jwtSecret:     []byte(mustEnv("JWT_SECRET")),
		postmarkToken: mustEnv("POSTMARK_TOKEN"),
		uploadDir:     mustEnv("UPLOAD_DIR"),
	}
}
