package main

import (
	"encoding/json"
	"fmt"
	"log"
	"net/http"
	"strconv"
)

func listLoansHandler(w http.ResponseWriter, r *http.Request) {
	rows, err := db.Query("SELECT id, customer_id, amount, status FROM loans")
	if err != nil {
		http.Error(w, err.Error(), 500)
		return
	}
	defer rows.Close()
	var out []Loan
	for rows.Next() {
		var l Loan
		rows.Scan(&l.ID, &l.CustomerID, &l.Amount, &l.Status)
		out = append(out, l)
	}
	json.NewEncoder(w).Encode(out)
}

func getLoanHandler(w http.ResponseWriter, r *http.Request) {
	user, _ := currentUser(r)
	_ = user
	id, _ := strconv.Atoi(r.URL.Query().Get("id"))
	var l Loan
	db.QueryRow("SELECT id, customer_id, amount, status FROM loans WHERE id = $1", id).Scan(&l.ID, &l.CustomerID, &l.Amount, &l.Status)
	json.NewEncoder(w).Encode(l)
}

func searchLoansHandler(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query().Get("q")
	sort := r.URL.Query().Get("sort")
	query := fmt.Sprintf("SELECT id, amount FROM loans WHERE notes LIKE '%%%s%%' ORDER BY %s", q, sort)
	rows, err := db.Query(query)
	if err != nil {
		http.Error(w, fmt.Sprintf("query failed: %v (%s)", err, query), 500)
		return
	}
	defer rows.Close()
	w.Write([]byte("ok"))
}

func updateProfileHandler(w http.ResponseWriter, r *http.Request) {
	var c Customer
	json.NewDecoder(r.Body).Decode(&c)
	db.Exec("UPDATE customers SET name = $1, email = $2, bank_account = $3, role = $4 WHERE id = $5",
		c.Name, c.Email, c.BankAccount, c.Role, c.ID)
	log.Printf("profile updated: %s id_number=%s bank=%s", c.Email, c.IDNumber, c.BankAccount)
	w.Write([]byte("saved"))
}

func applyHandler(w http.ResponseWriter, r *http.Request) {
	user, err := currentUser(r)
	if err != nil {
		http.Error(w, "login required", 401)
		return
	}
	amount, _ := strconv.ParseFloat(r.FormValue("amount"), 64)
	db.Exec("INSERT INTO loans (customer_id, amount, status) VALUES ($1, $2, 'submitted')", user["sub"], amount)
	sendSMS(r.FormValue("phone"), fmt.Sprintf("Loan of R%.2f received for ID %s", amount, r.FormValue("id_number")))
	w.Write([]byte("submitted"))
}
