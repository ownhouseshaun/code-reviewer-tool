package main

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"log/slog"
	"net/http"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"golang.org/x/crypto/bcrypt"
)

type ctxKey struct{}

type user struct {
	ID   int
	Role string
}

var dummyHash, _ = bcrypt.GenerateFromPassword([]byte("not-a-real-password"), bcrypt.DefaultCost)

func randomToken() string {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	return hex.EncodeToString(b)
}

func (a *app) login(w http.ResponseWriter, r *http.Request) {
	var body struct{ Email, Password string }
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&body); err != nil {
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}
	var id int
	var role string
	hash := dummyHash
	err := a.db.QueryRowContext(r.Context(), "SELECT id, password_hash, role FROM customers WHERE email = $1",
		body.Email).Scan(&id, &hash, &role)
	if bcrypt.CompareHashAndPassword(hash, []byte(body.Password)) != nil || err != nil {
		slog.Info("login failed")
		http.Error(w, "Incorrect email or password", http.StatusUnauthorized)
		return
	}
	now := time.Now()
	token := jwt.NewWithClaims(jwt.SigningMethodHS256, jwt.MapClaims{
		"sub": id, "role": role, "aud": "loandesk", "iat": now.Unix(), "exp": now.Add(time.Hour).Unix()})
	signed, err := token.SignedString(a.cfg.jwtSecret)
	if err != nil {
		http.Error(w, "server error", http.StatusInternalServerError)
		return
	}
	slog.Info("login ok", "user_id", id)
	http.SetCookie(w, &http.Cookie{Name: "session", Value: signed, HttpOnly: true, Secure: true,
		SameSite: http.SameSiteStrictMode, Path: "/", MaxAge: 3600})
	w.Write([]byte("ok"))
}

// requireLogin rejects any request without a valid, unexpired, correctly signed session.
func (a *app) requireLogin(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		c, err := r.Cookie("session")
		if err != nil {
			http.Error(w, "login required", http.StatusUnauthorized)
			return
		}
		claims := jwt.MapClaims{}
		_, err = jwt.ParseWithClaims(c.Value, claims, func(t *jwt.Token) (any, error) { return a.cfg.jwtSecret, nil },
			jwt.WithValidMethods([]string{"HS256"}), jwt.WithAudience("loandesk"), jwt.WithExpirationRequired())
		if err != nil {
			http.Error(w, "login required", http.StatusUnauthorized)
			return
		}
		sub, _ := claims["sub"].(float64)
		role, _ := claims["role"].(string)
		next(w, r.WithContext(context.WithValue(r.Context(), ctxKey{}, user{ID: int(sub), Role: role})))
	}
}

// requireStaff allows only staff and admins, after the login check.
func (a *app) requireStaff(next http.HandlerFunc) http.HandlerFunc {
	return a.requireLogin(func(w http.ResponseWriter, r *http.Request) {
		u := r.Context().Value(ctxKey{}).(user)
		if u.Role != "staff" && u.Role != "admin" {
			http.Error(w, "staff only", http.StatusForbidden)
			return
		}
		next(w, r)
	})
}

func currentUser(r *http.Request) user {
	return r.Context().Value(ctxKey{}).(user)
}

func (a *app) resetPassword(w http.ResponseWriter, r *http.Request) {
	email := r.FormValue("email")
	code := randomToken()
	if _, err := a.db.ExecContext(r.Context(), "UPDATE customers SET reset_hash = $1, reset_expires = now() + interval '15 minutes' WHERE email = $2",
		hashToken(code), email); err != nil {
		slog.Error("reset failed", "err", err)
	}
	a.mailResetLink(email, code)
	w.Write([]byte("If the email is registered, a reset link has been sent."))
}
