package main

import (
	"encoding/csv"
	"html/template"
	"log/slog"
	"net/http"
	"strings"
)

var noteTmpl = template.Must(template.New("note").Parse(`<div class="note">{{.}}</div>`))

func (a *app) approveLoan(w http.ResponseWriter, r *http.Request) {
	staff := currentUser(r)
	res, err := a.db.ExecContext(r.Context(), "UPDATE loans SET status = 'approved', approved_by = $1 WHERE id = $2 AND status = 'submitted' AND customer_id <> $1",
		staff.ID, r.FormValue("id"))
	if n, _ := res.RowsAffected(); err != nil || n == 0 {
		http.Error(w, "cannot approve this loan", http.StatusConflict)
		return
	}
	slog.Info("loan approved", "loan_id", r.FormValue("id"), "by", staff.ID)
	w.Write([]byte("approved"))
}

// export gives finance the loan book with masked identity numbers; full details stay in the database.
func (a *app) export(w http.ResponseWriter, r *http.Request) {
	rows, err := a.db.QueryContext(r.Context(), "SELECT l.id, l.amount, l.status, right(c.id_number, 4) FROM loans l JOIN customers c ON c.id = l.customer_id")
	if err != nil {
		http.Error(w, "server error", http.StatusInternalServerError)
		return
	}
	defer rows.Close()
	slog.Info("loan book exported", "by", currentUser(r).ID)
	out := csv.NewWriter(w)
	for rows.Next() {
		var id, amount, status, last4 string
		if rows.Scan(&id, &amount, &status, &last4) == nil {
			out.Write([]string{id, amount, status, "*********" + last4})
		}
	}
	out.Flush()
}

func (a *app) previewNote(w http.ResponseWriter, r *http.Request) {
	noteTmpl.Execute(w, r.FormValue("note"))
}

func (a *app) continueTo(w http.ResponseWriter, r *http.Request) {
	next := r.URL.Query().Get("next")
	if !strings.HasPrefix(next, "/") || strings.HasPrefix(next, "//") || strings.Contains(next, "\\") {
		next = "/"
	}
	http.Redirect(w, r, next, http.StatusFound)
}
