// Command rfscoutweb runs the RFScout ingestion API, device-approval
// admin page, and map viewer as a single HTTP server. It also provides
// subcommands for managing admin accounts, which are stored in the
// database rather than the config file.
package main

import (
	"bufio"
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"log"
	"net/http"
	"os"
	"os/signal"
	"sort"
	"syscall"
	"time"

	"github.com/netsurf916/RFScoutWeb/internal/admin"
	"github.com/netsurf916/RFScoutWeb/internal/analysis"
	"github.com/netsurf916/RFScoutWeb/internal/config"
	"github.com/netsurf916/RFScoutWeb/internal/geo"
	"github.com/netsurf916/RFScoutWeb/internal/ingest"
	"github.com/netsurf916/RFScoutWeb/internal/live"
	"github.com/netsurf916/RFScoutWeb/internal/mapviz"
	"github.com/netsurf916/RFScoutWeb/internal/store"
	"github.com/netsurf916/RFScoutWeb/internal/web"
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
		case "analyze":
			runAnalyze(os.Args[2:])
			return
		case "reanalyze":
			runReanalyze(os.Args[2:])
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

	// Rebuild cached position estimates after an estimator upgrade. The
	// map keeps serving the old ones until each is replaced.
	go func() {
		start := time.Now()
		if n, err := db.RecomputeEstimatesIfStale(); err != nil {
			log.Printf("refresh estimates: %v", err)
		} else if n > 0 {
			log.Printf("refresh estimates: recomputed %d BSSIDs for estimator v%d in %s", n, geo.Version, time.Since(start).Round(time.Second))
		}
	}()

	ips, err := web.NewClientIPResolver(cfg.TrustedProxies, cfg.ClientIPHeader)
	if err != nil {
		log.Fatalf("config: %v", err)
	}

	events := live.NewBroker()
	ingestHandler := ingest.New(db, cfg.PCAPArchiveDir)
	ingestHandler.IPs = ips
	ingestHandler.Live = events
	// Captures are analyzed in the background, including every archive an
	// older analyzer version processed, so the map catches up on its own
	// after an upgrade.
	worker := store.NewAnalysisWorker(db, cfg.PCAPArchiveDir)
	worker.Live = events
	ingestHandler.Analyzer = worker
	go worker.Run(context.Background())

	adminHandler := admin.New(db, cfg.PCAPArchiveDir)
	adminHandler.Auth = &web.BasicAuth{
		Checker:  db,
		IPs:      ips,
		Failures: web.DefaultAuthFailureLimiter(),
		Realm:    "RFScoutWeb admin",
	}
	adminHandler.CrossOrigin = http.NewCrossOriginProtection()
	for _, origin := range cfg.TrustedOrigins {
		if err := adminHandler.CrossOrigin.AddTrustedOrigin(origin); err != nil {
			log.Fatalf("config: trusted_origins: %v", err)
		}
	}

	mux := http.NewServeMux()
	ingestHandler.Register(mux, cfg.RoutePrefix)
	adminHandler.Register(mux, cfg.RoutePrefix)
	// The map has no authentication of its own: it must be served behind
	// a reverse proxy that requires a login for its path (see README.md).
	mapHandler := mapviz.New(db)
	mapHandler.Live = events
	mapHandler.Register(mux, cfg.RoutePrefix)

	srv := &http.Server{
		Addr:              cfg.ListenAddr,
		Handler:           web.LogRequests(ips, web.SecurityHeaders(mux)),
		ReadHeaderTimeout: 10 * time.Second,
		// Generous enough for a maximum-size PCAPNG upload over a slow
		// link, while still bounding how long a stalled or deliberately
		// slow client can hold a connection.
		ReadTimeout:    10 * time.Minute,
		WriteTimeout:   10 * time.Minute,
		IdleTimeout:    2 * time.Minute,
		MaxHeaderBytes: 64 << 10,
	}

	log.Printf("rfscoutweb listening on %s (route_prefix=%q)", cfg.ListenAddr, cfg.RoutePrefix)
	failed := make(chan error, 1)
	go func() { failed <- srv.ListenAndServe() }()
	stop := make(chan os.Signal, 1)
	signal.Notify(stop, os.Interrupt, syscall.SIGTERM)
	select {
	case err := <-failed:
		log.Fatal(err)
	case sig := <-stop:
		// Stop on request rather than being killed, so the deferred
		// db.Close folds the write-ahead log back into the database file
		// and a plain copy of that file is a complete backup.
		log.Printf("%s: shutting down", sig)
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if err := srv.Shutdown(ctx); err != nil {
			srv.Close() // a live-events stream never finishes on its own
		}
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

// runAnalyze implements `rfscoutweb analyze <capture.pcapng>`: runs the
// analyzer on a file without touching any database and prints a summary
// as JSON. Useful for checking a capture or a change to the analyzer.
func runAnalyze(args []string) {
	fs := flag.NewFlagSet("analyze", flag.ExitOnError)
	top := fs.Int("devices", 25, "how many devices to list, most packets first")
	fs.Parse(args)
	if fs.NArg() != 1 {
		log.Fatal("usage: rfscoutweb analyze [-devices N] <capture.pcapng>")
	}
	f, err := os.Open(fs.Arg(0))
	if err != nil {
		log.Fatal(err)
	}
	defer f.Close()
	start := time.Now()
	res, err := analysis.Analyze(f)
	if err != nil {
		log.Fatalf("analyze: %v", err)
	}
	devs := make([]*analysis.Device, 0, len(res.Devices))
	for _, d := range res.Devices {
		devs = append(devs, d)
	}
	sort.Slice(devs, func(i, j int) bool {
		if devs[i].Case.Score != devs[j].Case.Score {
			return devs[i].Case.Score > devs[j].Case.Score
		}
		return devs[i].Packets > devs[j].Packets
	})
	if len(devs) > *top {
		devs = devs[:*top]
	}
	type row struct {
		MAC, Kind, Vendor, SSID, Auth, Class, Brand string
		AddrType                                    uint8
		Score, Packets                              int
		Names, Probes, Tags                         []string
		Assoc                                       string
	}
	rows := make([]row, 0, len(devs))
	for _, d := range devs {
		r := row{MAC: d.MAC.String(), Kind: analysis.DeviceKind(d), Vendor: d.Vendor, SSID: d.SSID, Auth: d.Auth,
			Class: d.Case.Class, Brand: d.Case.Brand, AddrType: d.AddrType, Score: d.Case.Score, Packets: d.Packets}
		for n := range d.Names {
			r.Names = append(r.Names, n)
		}
		for p := range d.ProbeSSIDs {
			r.Probes = append(r.Probes, p)
		}
		for t := range d.Tags {
			r.Tags = append(r.Tags, t)
		}
		if a := analysis.TopAssociation(d); a != nil {
			r.Assoc = a.String()
		}
		rows = append(rows, r)
	}
	out := map[string]any{"elapsed": time.Since(start).String(), "stats": res.Stats, "devices": rows,
		"events": res.Events, "remote_id": len(res.RemoteID), "track_points": len(res.Track)}
	enc := json.NewEncoder(os.Stdout)
	enc.SetIndent("", "  ")
	enc.Encode(out)
}

// runReanalyze implements `rfscoutweb reanalyze -config <path> [-all]`:
// reanalyzes archived captures now (the server's worker otherwise does this
// in the background), rebuilding their derived rows.
func runReanalyze(args []string) {
	fs := flag.NewFlagSet("reanalyze", flag.ExitOnError)
	configPath := fs.String("config", "rfscoutweb.json", "path to the JSON config file")
	all := fs.Bool("all", false, "reanalyze every capture, not just those from an older analyzer version")
	fs.Parse(args)
	cfg, err := config.Load(*configPath)
	if err != nil {
		log.Fatalf("config: %v", err)
	}
	db := openStoreForCLI(*configPath)
	defer db.Close()
	if *all {
		if err := db.MarkAllCapturesStale(); err != nil {
			log.Fatal(err)
		}
	}
	w := store.NewAnalysisWorker(db, cfg.PCAPArchiveDir)
	n, err := w.RunPending()
	if err != nil {
		log.Fatalf("reanalyze: %v", err)
	}
	fmt.Printf("analyzed %d captures\n", n)
}
