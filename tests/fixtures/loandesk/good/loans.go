package main

import (
	"encoding/json"
	"log/slog"
	"net/http"
	"strconv"
)

var sortColumns = map[string]string{"amount": "amount", "date": "created_at"}

func (a *app) myLoans(w http.ResponseWriter, r *http.Request) {
	u := currentUser(r)
	rows, err := a.db.QueryContext(r.Context(), "SELECT id, customer_id, amount, status FROM loans WHERE customer_id = $1", u.ID)
	if err != nil {
		slog.Error("list loans", "err", err)
		http.Error(w, "server error", http.StatusInternalServerError)
		return
	}
	defer rows.Close()
	out := []Loan{}
	for rows.Next() {
		var l Loan
		if err := rows.Scan(&l.ID, &l.CustomerID, &l.Amount, &l.Status); err == nil {
			out = append(out, l)
		}
	}
	json.NewEncoder(w).Encode(out)
}

func (a *app) getLoan(w http.ResponseWriter, r *http.Request) {
	u := currentUser(r)
	id, err := strconv.Atoi(r.URL.Query().Get("id"))
	if err != nil {
		http.Error(w, "bad id", http.StatusBadRequest)
		return
	}
	var l Loan
	err = a.db.QueryRowContext(r.Context(), "SELECT id, customer_id, amount, status FROM loans WHERE id = $1 AND customer_id = $2",
		id, u.ID).Scan(&l.ID, &l.CustomerID, &l.Amount, &l.Status)
	if err != nil {
		http.Error(w, "not found", http.StatusNotFound)
		return
	}
	json.NewEncoder(w).Encode(l)
}

func (a *app) searchLoans(w http.ResponseWriter, r *http.Request) {
	u := currentUser(r)
	col, ok := sortColumns[r.URL.Query().Get("sort")]
	if !ok {
		col = "created_at"
	}
	rows, err := a.db.QueryContext(r.Context(), "SELECT id, amount FROM loans WHERE customer_id = $1 AND notes ILIKE '%' || $2 || '%' ORDER BY "+col,
		u.ID, r.URL.Query().Get("q"))
	if err != nil {
		slog.Error("search loans", "err", err)
		http.Error(w, "server error", http.StatusInternalServerError)
		return
	}
	defer rows.Close()
	w.Write([]byte("ok"))
}

func (a *app) updateProfile(w http.ResponseWriter, r *http.Request) {
	u := currentUser(r)
	var p ProfileUpdate
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&p); err != nil {
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}
	a.db.ExecContext(r.Context(), "UPDATE customers SET name = $1, phone = $2 WHERE id = $3", p.Name, p.Phone, u.ID)
	slog.Info("profile updated", "user_id", u.ID)
	w.Write([]byte("saved"))
}

func (a *app) apply(w http.ResponseWriter, r *http.Request) {
	u := currentUser(r)
	amount, err := strconv.ParseFloat(r.FormValue("amount"), 64)
	if err != nil || amount <= 0 || amount > 50000 {
		http.Error(w, "amount must be between R1 and R50 000", http.StatusBadRequest)
		return
	}
	a.db.ExecContext(r.Context(), "INSERT INTO loans (customer_id, amount, status) VALUES ($1, $2, 'submitted')", u.ID, amount)
	slog.Info("loan applied", "user_id", u.ID)
	w.Write([]byte("submitted"))
}
