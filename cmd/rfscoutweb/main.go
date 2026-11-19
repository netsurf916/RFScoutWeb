// Command rfscoutweb runs the RFScout ingestion API, device-approval
// admin page, and map viewer as a single HTTP server. It also provides
// subcommands for managing admin accounts, which are stored in the
// database rather than the config file.
package main

import (
	"bufio"
	"flag"
	"fmt"
	"log"
	"net/http"
	"os"
	"time"

	"github.com/netsurf916/RFScoutWeb/internal/admin"
	"github.com/netsurf916/RFScoutWeb/internal/config"
	"github.com/netsurf916/RFScoutWeb/internal/ingest"
	"github.com/netsurf916/RFScoutWeb/internal/mapviz"
	"github.com/netsurf916/RFScoutWeb/internal/store"
)

func main() {
	if len(os.Args) > 1 {
		switch os.Args[1] {
		case "create-user":
			runCreateUser(os.Args[2:])
			return
		case "list-users":
			runListUsers(os.Args[2:])
			return
		case "delete-user":
			runDeleteUser(os.Args[2:])
			return
		case "recompute-estimates":
			runRecomputeEstimates(os.Args[2:])
			return
		}
	}
	runServer(os.Args[1:])
}

func runServer(args []string) {
	fs := flag.NewFlagSet("rfscoutweb", flag.ExitOnError)
	configPath := fs.String("config", "rfscoutweb.json", "path to the JSON config file")
	fs.Parse(args)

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
	ingest.New(db, cfg.PCAPArchiveDir).Register(mux, cfg.RoutePrefix)
	admin.New(db, cfg.PCAPArchiveDir).Register(mux, cfg.RoutePrefix)
	mapviz.New(db).Register(mux, cfg.RoutePrefix)

	srv := &http.Server{
		Addr:              cfg.ListenAddr,
		Handler:           logRequests(mux),
		ReadHeaderTimeout: 10 * time.Second,
	}

	log.Printf("rfscoutweb listening on %s (route_prefix=%q)", cfg.ListenAddr, cfg.RoutePrefix)
	if err := srv.ListenAndServe(); err != nil {
		log.Fatal(err)
	}
}

// runCreateUser implements `rfscoutweb create-user -config <path> <username>`.
// It creates the account if new, or resets its password if it already
// exists. The password is read from stdin so it never appears in shell
// history or a process listing.
func runCreateUser(args []string) {
	fs := flag.NewFlagSet("create-user", flag.ExitOnError)
	configPath := fs.String("config", "rfscoutweb.json", "path to the JSON config file")
	fs.Parse(args)
	if fs.NArg() != 1 {
		log.Fatal("usage: rfscoutweb create-user -config <path> <username>")
	}
	username := fs.Arg(0)

	db := openStoreForCLI(*configPath)
	defer db.Close()

	password := readPasswordFromStdin()
	if err := db.CreateOrUpdateAdminUser(username, password); err != nil {
		log.Fatalf("create user: %v", err)
	}
	fmt.Printf("admin user %q created/updated\n", username)
}

// runListUsers implements `rfscoutweb list-users -config <path>`.
func runListUsers(args []string) {
	fs := flag.NewFlagSet("list-users", flag.ExitOnError)
	configPath := fs.String("config", "rfscoutweb.json", "path to the JSON config file")
	fs.Parse(args)

	db := openStoreForCLI(*configPath)
	defer db.Close()

	users, err := db.ListAdminUsernames()
	if err != nil {
		log.Fatalf("list users: %v", err)
	}
	for _, u := range users {
		fmt.Println(u)
	}
}

// runDeleteUser implements `rfscoutweb delete-user -config <path> <username>`.
func runDeleteUser(args []string) {
	fs := flag.NewFlagSet("delete-user", flag.ExitOnError)
	configPath := fs.String("config", "rfscoutweb.json", "path to the JSON config file")
	fs.Parse(args)
	if fs.NArg() != 1 {
		log.Fatal("usage: rfscoutweb delete-user -config <path> <username>")
	}
	username := fs.Arg(0)

	db := openStoreForCLI(*configPath)
	defer db.Close()

	if err := db.DeleteAdminUser(username); err != nil {
		log.Fatalf("delete user: %v", err)
	}
	fmt.Printf("admin user %q deleted\n", username)
}

// runRecomputeEstimates implements `rfscoutweb recompute-estimates -config
// <path>`: rebuilds every BSSID's position estimate from scratch off its
// stored raw records. Ordinary ingestion already keeps estimates current
// incrementally; this is for backfilling records that predate the
// estimates table, or after changing the estimation algorithm itself.
func runRecomputeEstimates(args []string) {
	fs := flag.NewFlagSet("recompute-estimates", flag.ExitOnError)
	configPath := fs.String("config", "rfscoutweb.json", "path to the JSON config file")
	fs.Parse(args)

	db := openStoreForCLI(*configPath)
	defer db.Close()

	start := time.Now()
	n, err := db.RecomputeAllEstimates()
	if err != nil {
		log.Fatalf("recompute estimates: %v", err)
	}
	fmt.Printf("recomputed %d BSSID estimates in %s\n", n, time.Since(start).Round(time.Millisecond))
}

func openStoreForCLI(configPath string) *store.Store {
	cfg, err := config.Load(configPath)
	if err != nil {
		log.Fatalf("config: %v", err)
	}
	db, err := store.Open(cfg.DBPath)
	if err != nil {
		log.Fatalf("store: %v", err)
	}
	return db
}

func readPasswordFromStdin() string {
	fmt.Fprint(os.Stderr, "Password: ")
	scanner := bufio.NewScanner(os.Stdin)
	if !scanner.Scan() {
		log.Fatal("no password read from stdin")
	}
	password := scanner.Text()
	if password == "" {
		log.Fatal("password must not be empty")
	}
	return password
}

func logRequests(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		start := time.Now()
		next.ServeHTTP(w, r)
		log.Printf("%s %s %s", r.Method, r.URL.Path, time.Since(start))
	})
}
