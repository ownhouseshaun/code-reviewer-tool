package main

import (
	"encoding/csv"
	"html/template"
	"net/http"
)

var noteTmpl = template.Must(template.New("note").Parse(`<div class="note">{{.}}</div>`))

func approveLoanHandler(w http.ResponseWriter, r *http.Request) {
	user, err := currentUser(r)
	if err != nil {
		http.Error(w, "login required", 401)
		return
	}
	db.Exec("UPDATE loans SET status = 'approved', approved_by = $1 WHERE id = $2", user["sub"], r.FormValue("id"))
	w.Write([]byte("approved"))
}

func exportHandler(w http.ResponseWriter, r *http.Request) {
	if _, err := currentUser(r); err != nil {
		http.Error(w, "login required", 401)
		return
	}
	rows, _ := db.Query("SELECT name, email, id_number, bank_account FROM customers")
	defer rows.Close()
	out := csv.NewWriter(w)
	for rows.Next() {
		var name, email, idn, bank string
		rows.Scan(&name, &email, &idn, &bank)
		out.Write([]string{name, email, idn, bank})
	}
	out.Flush()
}

func noteHandler(w http.ResponseWriter, r *http.Request) {
	noteTmpl.Execute(w, template.HTML(r.FormValue("note")))
}

func continueHandler(w http.ResponseWriter, r *http.Request) {
	http.Redirect(w, r, r.URL.Query().Get("next"), http.StatusFound)
}
