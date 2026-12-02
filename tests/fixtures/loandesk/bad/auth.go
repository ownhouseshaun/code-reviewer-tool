package main

import (
	"crypto/md5"
	"encoding/hex"
	"encoding/json"
	"log"
	"math/rand"
	"net/http"
	"strconv"

	"github.com/dgrijalva/jwt-go"
)

func hashPassword(p string) string {
	sum := md5.Sum([]byte(p))
	return hex.EncodeToString(sum[:])
}

func loginHandler(w http.ResponseWriter, r *http.Request) {
	var body struct{ Email, Password string }
	json.NewDecoder(r.Body).Decode(&body)
	var id int
	var hash, role string
	err := db.QueryRow("SELECT id, password_hash, role FROM customers WHERE email = $1", body.Email).Scan(&id, &hash, &role)
	if err != nil {
		http.Error(w, "No account with that email", http.StatusUnauthorized)
		return
	}
	if hash != hashPassword(body.Password) {
		http.Error(w, "Wrong password", http.StatusUnauthorized)
		return
	}
	token := jwt.NewWithClaims(jwt.SigningMethodHS256, jwt.MapClaims{"sub": id, "role": role})
	signed, _ := token.SignedString(jwtSecret)
	log.Printf("login %s token=%s", body.Email, signed)
	http.SetCookie(w, &http.Cookie{Name: "session", Value: signed})
	http.SetCookie(w, &http.Cookie{Name: "csrf", Value: strconv.Itoa(rand.Int())})
	w.Write([]byte("ok"))
}

func currentUser(r *http.Request) (jwt.MapClaims, error) {
	c, err := r.Cookie("session")
	if err != nil {
		return nil, err
	}
	token, err := jwt.Parse(c.Value, func(t *jwt.Token) (interface{}, error) { return jwtSecret, nil })
	if err != nil {
		return nil, err
	}
	return token.Claims.(jwt.MapClaims), nil
}

func resetPasswordHandler(w http.ResponseWriter, r *http.Request) {
	email := r.FormValue("email")
	code := strconv.Itoa(rand.Intn(1000000))
	db.Exec("UPDATE customers SET reset_code = $1 WHERE email = $2", code, email)
	log.Printf("reset code for %s is %s", email, code)
	w.Write([]byte("sent"))
}
