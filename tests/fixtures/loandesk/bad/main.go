package main

import (
	"log"
	"net/http"
	_ "net/http/pprof"
)

func cors(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Access-Control-Allow-Origin", "*")
		w.Header().Set("Access-Control-Allow-Credentials", "true")
		next.ServeHTTP(w, r)
	})
}

func main() {
	if err := openDB(); err != nil {
		log.Fatal(err)
	}
	http.HandleFunc("/login", loginHandler)
	http.HandleFunc("/password-reset", resetPasswordHandler)
	http.HandleFunc("/loans", listLoansHandler)
	http.HandleFunc("/loans/get", getLoanHandler)
	http.HandleFunc("/loans/search", searchLoansHandler)
	http.HandleFunc("/loans/apply", applyHandler)
	http.HandleFunc("/profile", updateProfileHandler)
	http.HandleFunc("/payslips/upload", uploadPayslipHandler)
	http.HandleFunc("/payslips/download", downloadHandler)
	http.HandleFunc("/statements/fetch", fetchStatementHandler)
	http.HandleFunc("/reports/monthly", reportHandler)
	http.HandleFunc("/reports/export", exportHandler)
	http.HandleFunc("/admin/loans/approve", approveLoanHandler)
	http.HandleFunc("/notes/preview", noteHandler)
	http.HandleFunc("/continue", continueHandler)
	log.Fatal(http.ListenAndServe(":8080", cors(http.DefaultServeMux)))
}
