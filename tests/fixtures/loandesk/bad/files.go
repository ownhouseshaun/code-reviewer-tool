package main

import (
	"crypto/tls"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
)

func uploadPayslipHandler(w http.ResponseWriter, r *http.Request) {
	file, header, err := r.FormFile("payslip")
	if err != nil {
		http.Error(w, err.Error(), 400)
		return
	}
	defer file.Close()
	data, _ := io.ReadAll(file)
	os.WriteFile(filepath.Join(uploadDir, header.Filename), data, 0644)
	w.Write([]byte("uploaded"))
}

func downloadHandler(w http.ResponseWriter, r *http.Request) {
	http.ServeFile(w, r, filepath.Join(uploadDir, r.URL.Query().Get("file")))
}

func reportHandler(w http.ResponseWriter, r *http.Request) {
	month := r.URL.Query().Get("month")
	out, _ := exec.Command("sh", "-c", "generate-report --month "+month).Output()
	w.Write(out)
}

var insecureClient = &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}}

func fetchStatementHandler(w http.ResponseWriter, r *http.Request) {
	resp, err := insecureClient.Get(r.URL.Query().Get("url"))
	if err != nil {
		http.Error(w, err.Error(), 502)
		return
	}
	defer resp.Body.Close()
	io.Copy(w, resp.Body)
}

func sendSMS(to, text string) {
	req, _ := http.NewRequest("POST", "https://api.twilio.com/2010-04-01/Messages.json", nil)
	req.Header.Set("Authorization", "Bearer "+smsAPIKey)
	q := req.URL.Query()
	q.Set("To", to)
	q.Set("Body", text)
	req.URL.RawQuery = q.Encode()
	http.DefaultClient.Do(req)
}
