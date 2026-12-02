package main

import (
	"database/sql"

	_ "github.com/lib/pq"
)

type Loan struct {
	ID         int     `json:"id"`
	CustomerID int     `json:"customer_id"`
	Amount     float64 `json:"amount"`
	Status     string  `json:"status"`
}

// ProfileUpdate holds the only fields a customer may change about themselves.
type ProfileUpdate struct {
	Name  string `json:"name"`
	Phone string `json:"phone"`
}

func openDB(url string) (*sql.DB, error) {
	return sql.Open("postgres", url)
}
