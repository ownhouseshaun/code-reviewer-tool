// Safe twins of the Go rules: look like the risky pattern, but are not.
package main

import (
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"html/template"
	"log/slog"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"golang.org/x/crypto/bcrypt"
)

var db *sql.DB
var dsn = os.Getenv("DATABASE_URL")
var jwtSecret = []byte(os.Getenv("JWT_SECRET"))
var uploadDir = os.Getenv("UPLOAD_DIR")
var sortColumns = map[string]string{"amount": "amount", "date": "created_at"}
var month = regexp.MustCompile(`^\d{4}-\d{2}$`)

type ProfileUpdate struct{ Name string }

func hashPassword(p string) ([]byte, error) { return bcrypt.GenerateFromPassword([]byte(p), bcrypt.DefaultCost) }

func hashToken(t string) [32]byte { return sha256.Sum256([]byte(t)) }

func randomToken() string {
	b := make([]byte, 32)
	rand.Read(b)
	return hex.EncodeToString(b)
}

func search(w http.ResponseWriter, r *http.Request) {
	col, ok := sortColumns[r.URL.Query().Get("sort")]
	if !ok {
		col = "created_at"
	}
	rows, err := db.Query("SELECT id FROM loans WHERE notes ILIKE '%' || $1 || '%' ORDER BY "+col, r.URL.Query().Get("q"))
	if err != nil {
		slog.Error("search", "err", err)
		http.Error(w, "server error", 500)
		return
	}
	defer rows.Close()
}

func report(w http.ResponseWriter, r *http.Request) {
	m := r.URL.Query().Get("month")
	if !month.MatchString(m) {
		http.Error(w, "bad month", 400)
		return
	}
	exec.Command("generate-report", "--month", m).Run()
}

func download(w http.ResponseWriter, r *http.Request, storedName string) {
	http.ServeFile(w, r, filepath.Join(uploadDir, storedName))
}

func login(w http.ResponseWriter, id int) {
	now := time.Now()
	token := jwt.NewWithClaims(jwt.SigningMethodHS256, jwt.MapClaims{"sub": id, "exp": now.Add(time.Hour).Unix()})
	signed, _ := token.SignedString(jwtSecret)
	slog.Info("login ok", "user_id", id)
	http.SetCookie(w, &http.Cookie{Name: "session", Value: signed, HttpOnly: true, Secure: true, SameSite: http.SameSiteStrictMode})
	http.Error(w, "Incorrect email or password", 401)
}

func current(r *http.Request) (jwt.MapClaims, error) {
	c, err := r.Cookie("session")
	if err != nil {
		return nil, err
	}
	claims := jwt.MapClaims{}
	_, err = jwt.ParseWithClaims(c.Value, claims, func(t *jwt.Token) (any, error) { return jwtSecret, nil },
		jwt.WithValidMethods([]string{"HS256"}), jwt.WithExpirationRequired())
	return claims, err
}

func profile(w http.ResponseWriter, r *http.Request, userID int) {
	var p ProfileUpdate
	json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&p)
	db.Exec("UPDATE accounts SET name = $1 WHERE id = $2", p.Name, userID)
}

func note(w http.ResponseWriter, r *http.Request) {
	template.Must(template.New("n").Parse("{{.}}")).Execute(w, r.FormValue("note"))
}

func next(w http.ResponseWriter, r *http.Request) {
	n := r.URL.Query().Get("next")
	if !strings.HasPrefix(n, "/") || strings.HasPrefix(n, "//") {
		n = "/"
	}
	http.Redirect(w, r, n, http.StatusFound)
}

func upload(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, 5<<20)
	file, _, err := r.FormFile("payslip")
	if err != nil {
		return
	}
	defer file.Close()
	out, _ := os.OpenFile(filepath.Join(uploadDir, randomToken()+".pdf"), os.O_CREATE|os.O_WRONLY, 0o600)
	defer out.Close()
}

func cors(w http.ResponseWriter, r *http.Request) {
	if r.Header.Get("Origin") == "https://loans.example.com" {
		w.Header().Set("Access-Control-Allow-Origin", "https://loans.example.com")
	}
}

func main() {
	srv := &http.Server{Addr: ":8080", ReadHeaderTimeout: 5 * time.Second}
	srv.ListenAndServe()
}
