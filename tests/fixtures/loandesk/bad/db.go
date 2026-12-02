package main

import (
	"database/sql"

	_ "github.com/lib/pq"
)

var db *sql.DB

func openDB() error {
	var err error
	db, err = sql.Open("postgres", databaseURL)
	return err
}

type Customer struct {
	ID          int    `json:"id"`
	Name        string `json:"name"`
	Email       string `json:"email"`
	IDNumber    string `json:"id_number"`
	BankAccount string `json:"bank_account"`
	Role        string `json:"role"`
}

type Loan struct {
	ID         int     `json:"id"`
	CustomerID int     `json:"customer_id"`
	Amount     float64 `json:"amount"`
	Status     string  `json:"status"`
	ApprovedBy int     `json:"approved_by"`
}
