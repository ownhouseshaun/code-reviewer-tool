package main

import (
	"database/sql"
	"log"
	"net/http"
	"time"

	"golang.org/x/time/rate"
)

type app struct {
	cfg config
	db  *sql.DB
}

var loginLimiter = rate.NewLimiter(rate.Every(time.Second), 5)

func limit(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !loginLimiter.Allow() {
			http.Error(w, "too many requests", http.StatusTooManyRequests)
			return
		}
		next(w, r)
	}
}

func securityHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Security-Policy", "default-src 'self'")
		w.Header().Set("Strict-Transport-Security", "max-age=63072000; includeSubDomains")
		w.Header().Set("X-Frame-Options", "DENY")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		next.ServeHTTP(w, r)
	})
}

func main() {
	cfg := loadConfig()
	db, err := openDB(cfg.databaseURL)
	if err != nil {
		log.Fatal(err)
	}
	a := &app{cfg: cfg, db: db}
	mux := http.NewServeMux()
	mux.HandleFunc("POST /login", limit(a.login))
	mux.HandleFunc("POST /password-reset", limit(a.resetPassword))
	mux.HandleFunc("GET /loans", a.requireLogin(a.myLoans))
	mux.HandleFunc("GET /loans/get", a.requireLogin(a.getLoan))
	mux.HandleFunc("GET /loans/search", a.requireLogin(a.searchLoans))
	mux.HandleFunc("POST /loans/apply", a.requireLogin(a.apply))
	mux.HandleFunc("POST /profile", a.requireLogin(a.updateProfile))
	mux.HandleFunc("POST /payslips/upload", a.requireLogin(a.uploadPayslip))
	mux.HandleFunc("GET /payslips/download", a.requireLogin(a.downloadPayslip))
	mux.HandleFunc("GET /reports/monthly", a.requireStaff(a.monthlyReport))
	mux.HandleFunc("GET /reports/export", a.requireStaff(a.export))
	mux.HandleFunc("POST /admin/loans/approve", a.requireStaff(a.approveLoan))
	mux.HandleFunc("POST /notes/preview", a.requireLogin(a.previewNote))
	mux.HandleFunc("GET /continue", a.requireLogin(a.continueTo))
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, r *http.Request) { w.Write([]byte("ok")) })
	srv := &http.Server{Addr: ":8080", Handler: securityHeaders(mux), ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout: 30 * time.Second, WriteTimeout: 30 * time.Second, IdleTimeout: 60 * time.Second}
	log.Fatal(srv.ListenAndServe())
}
