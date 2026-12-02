package main

import (
	"io"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
)

const maxUpload = 5 << 20

var allowedTypes = map[string]string{"application/pdf": ".pdf", "image/png": ".png", "image/jpeg": ".jpg"}
var month = regexp.MustCompile(`^\d{4}-\d{2}$`)
var storedName = regexp.MustCompile(`^[a-f0-9]{64}\.(pdf|png|jpg)$`)

func (a *app) uploadPayslip(w http.ResponseWriter, r *http.Request) {
	u := currentUser(r)
	r.Body = http.MaxBytesReader(w, r.Body, maxUpload)
	file, _, err := r.FormFile("payslip")
	if err != nil {
		http.Error(w, "file missing or too large", http.StatusBadRequest)
		return
	}
	defer file.Close()
	head := make([]byte, 512)
	n, _ := io.ReadFull(file, head)
	ext, ok := allowedTypes[http.DetectContentType(head[:n])]
	if !ok {
		http.Error(w, "only PDF, PNG or JPEG", http.StatusBadRequest)
		return
	}
	name := randomToken() + ext
	out, err := os.OpenFile(filepath.Join(a.cfg.uploadDir, name), os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		http.Error(w, "server error", http.StatusInternalServerError)
		return
	}
	defer out.Close()
	out.Write(head[:n])
	io.Copy(out, file)
	a.db.ExecContext(r.Context(), "INSERT INTO payslips (customer_id, stored_name) VALUES ($1, $2)", u.ID, name)
	slog.Info("payslip uploaded", "user_id", u.ID)
	w.Write([]byte("uploaded"))
}

func (a *app) downloadPayslip(w http.ResponseWriter, r *http.Request) {
	u := currentUser(r)
	var name string
	err := a.db.QueryRowContext(r.Context(), "SELECT stored_name FROM payslips WHERE id = $1 AND customer_id = $2",
		r.URL.Query().Get("id"), u.ID).Scan(&name)
	if err != nil || !storedName.MatchString(name) {
		http.Error(w, "not found", http.StatusNotFound)
		return
	}
	http.ServeFile(w, r, filepath.Join(a.cfg.uploadDir, name))
}

func (a *app) monthlyReport(w http.ResponseWriter, r *http.Request) {
	m := r.URL.Query().Get("month")
	if !month.MatchString(m) {
		http.Error(w, "month must be YYYY-MM", http.StatusBadRequest)
		return
	}
	slog.Info("report requested", "month", m, "by", currentUser(r).ID)
	w.Write([]byte("queued"))
}
