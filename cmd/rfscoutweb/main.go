// Command rfscoutweb runs the RFScout ingestion API, device-approval
// admin page, and map viewer as a single HTTP server.
package main

import (
	"bufio"
	"flag"
	"fmt"
	"log"
	"net/http"
	"os"
	"time"

	"golang.org/x/crypto/bcrypt"

	"github.com/netsurf916/RFScoutWeb/internal/admin"
	"github.com/netsurf916/RFScoutWeb/internal/config"
	"github.com/netsurf916/RFScoutWeb/internal/ingest"
	"github.com/netsurf916/RFScoutWeb/internal/mapviz"
	"github.com/netsurf916/RFScoutWeb/internal/store"
)

func main() {
	if len(os.Args) > 1 && os.Args[1] == "hash-password" {
		runHashPassword()
		return
	}

	configPath := flag.String("config", "rfscoutweb.json", "path to the JSON config file")
	flag.Parse()

	cfg, err := config.Load(*configPath)
	if err != nil {
		log.Fatalf("config: %v", err)
	}

	db, err := store.Open(cfg.DBPath)
	if err != nil {
		log.Fatalf("store: %v", err)
	}
	defer db.Close()

	mux := http.NewServeMux()
	ingest.New(db).Register(mux)
	admin.New(db, cfg.AdminUsername, cfg.AdminPasswordHash).Register(mux)
	mapviz.New(db).Register(mux)

	srv := &http.Server{
		Addr:              cfg.ListenAddr,
		Handler:           logRequests(mux),
		ReadHeaderTimeout: 10 * time.Second,
	}

	log.Printf("rfscoutweb listening on %s", cfg.ListenAddr)
	if err := srv.ListenAndServe(); err != nil {
		log.Fatal(err)
	}
}

// runHashPassword is the `rfscoutweb hash-password` subcommand: it reads a
// password from stdin (so it never appears in shell history or a process
// list) and prints a bcrypt hash suitable for admin_password_hash in the
// config file.
func runHashPassword() {
	fmt.Fprint(os.Stderr, "Password: ")
	scanner := bufio.NewScanner(os.Stdin)
	if !scanner.Scan() {
		log.Fatal("no password read from stdin")
	}
	password := scanner.Text()
	if password == "" {
		log.Fatal("password must not be empty")
	}

	hash, err := bcrypt.GenerateFromPassword([]byte(password), bcrypt.DefaultCost)
	if err != nil {
		log.Fatalf("hash password: %v", err)
	}
	fmt.Println(string(hash))
}

func logRequests(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		start := time.Now()
		next.ServeHTTP(w, r)
		log.Printf("%s %s %s", r.Method, r.URL.Path, time.Since(start))
	})
}
