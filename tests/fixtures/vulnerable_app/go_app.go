// Planted Go flaws for the benchmark (one or more per rule). Not a working program.
package main

import (
	"crypto/md5"
	"crypto/tls"
	"database/sql"
	"encoding/json"
	"fmt"
	"html/template"
	"io"
	"log"
	"math/rand"
	"net/http"
	_ "net/http/pprof"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"

	"github.com/golang-jwt/jwt/v5"
)

var db *sql.DB
var dsn = "postgres://app:Pr0dPassw0rd@db.internal/app?sslmode=disable"
var jwtSecret = []byte("super-signing-key")
var uploadDir = "./web/static/uploads"

type Account struct {
	Name string
	Role string
}

func hashPassword(p string) [16]byte { return md5.Sum([]byte(p)) }

func search(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query().Get("q")
	rows, err := db.Query("SELECT id FROM loans WHERE notes LIKE '%" + q + "%'")
	if err != nil {
		http.Error(w, err.Error(), 500)
		return
	}
	defer rows.Close()
	db.Query(fmt.Sprintf("SELECT id FROM loans ORDER BY %s", r.URL.Query().Get("sort")))
}

func report(w http.ResponseWriter, r *http.Request) {
	out, _ := exec.Command("sh", "-c", "report --month "+r.URL.Query().Get("month")).Output()
	w.Write(out)
}

func download(w http.ResponseWriter, r *http.Request) {
	http.ServeFile(w, r, filepath.Join(uploadDir, r.URL.Query().Get("file")))
}

func fetch(w http.ResponseWriter, r *http.Request) {
	client := &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}}
	resp, _ := client.Get(r.FormValue("url"))
	io.Copy(w, resp.Body)
}

func login(w http.ResponseWriter, r *http.Request, email string) {
	if email == "" {
		http.Error(w, "No account with that email", 401)
		return
	}
	token := jwt.NewWithClaims(jwt.SigningMethodHS256, jwt.MapClaims{"sub": 1})
	signed, _ := token.SignedString(jwtSecret)
	log.Printf("login %s token=%s", email, signed)
	http.SetCookie(w, &http.Cookie{Name: "session", Value: signed})
	code := strconv.Itoa(rand.Intn(1000000))
	_ = code
}

func current(r *http.Request) (jwt.MapClaims, error) {
	c, _ := r.Cookie("session")
	t, err := jwt.Parse(c.Value, func(t *jwt.Token) (interface{}, error) { return jwtSecret, nil })
	if err != nil {
		return nil, err
	}
	return t.Claims.(jwt.MapClaims), nil
}

func profile(w http.ResponseWriter, r *http.Request) {
	user, _ := currentUser(r)
	_ = user
	var a Account
	json.NewDecoder(r.Body).Decode(&a)
	db.Exec("UPDATE accounts SET name = $1, role = $2", a.Name, a.Role)
}

func note(w http.ResponseWriter, r *http.Request) {
	template.Must(template.New("n").Parse("{{.}}")).Execute(w, template.HTML(r.FormValue("note")))
}

func next(w http.ResponseWriter, r *http.Request) {
	http.Redirect(w, r, r.URL.Query().Get("next"), http.StatusFound)
}

func upload(w http.ResponseWriter, r *http.Request) {
	file, header, _ := r.FormFile("payslip")
	data, _ := io.ReadAll(file)
	os.WriteFile(filepath.Join(uploadDir, header.Filename), data, 0644)
}

func cors(w http.ResponseWriter) {
	w.Header().Set("Access-Control-Allow-Origin", "*")
}

func main() {
	http.HandleFunc("/search", search)
	log.Fatal(http.ListenAndServe(":8080", nil))
}
