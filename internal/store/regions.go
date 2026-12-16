package store

import (
	"encoding/json"
	"errors"
	"fmt"
	"hash/fnv"
	"sort"
	"strconv"
	"strings"
)

// The map is served in chunks: the devices of one type in one region.
//
// A region is a cell of a fixed latitude/longitude grid, RegionsPerDegree
// to a degree: about 2.2 km north to south and, at 39 degrees north, 1.7 km
// east to west. That keeps the densest region seen so far (a residential
// area with 6,200 devices) to a few requests' worth of points.
const RegionsPerDegree = 50

// regionRow and regionCol place an estimate on the grid. The offsets make
// both values positive, so the truncating CAST is a floor. They are written
// exactly as in idx_estimates_region: SQLite only uses an index on an
// expression when the query repeats that expression.
const (
	regionRow = `CAST((e.center_lat + 90) * 50 AS INTEGER)`
	regionCol = `CAST((e.center_lon + 180) * 50 AS INTEGER)`
)

// regionIndexes are created by Open. The second covers everything Regions
// reads about a device, which keeps that pass over every mapped device off
// the much larger device_summary rows.
var regionIndexes = []string{
	`CREATE INDEX IF NOT EXISTS idx_estimates_region ON bssid_estimates(
		CAST((center_lat + 90) * 50 AS INTEGER), CAST((center_lon + 180) * 50 AS INTEGER))`,
	`CREATE INDEX IF NOT EXISTS idx_device_summary_map ON device_summary(
		mac, score, addr_type, kind, class, brand, following, vendor, updated_at, captures)`,
}

// PointType is the kind of device a chunk holds.
type PointType string

const (
	// TypeEvidence is any device with surveillance evidence or that
	// travels with a receiver, whatever its radio. There are few, and they
	// are what the map is for, so they form one chunk for the whole map.
	TypeEvidence PointType = "evidence"
	TypeAP       PointType = "ap"
	TypeStation  PointType = "station"
	TypeBLE      PointType = "ble"
	TypeOther    PointType = "other" // no capture has seen it
)

// pointType is the SQL for a joined row's PointType.
const pointType = `CASE
	WHEN COALESCE(e.classification,'') <> '' OR COALESCE(d.class,'') <> '' OR d.score > 0
		OR d.following = 1 OR COALESCE(d.brand,'') <> '' THEN 'evidence'
	WHEN d.kind IN ('ap','station','ble') THEN d.kind
	ELSE 'other' END`

// pointsFrom joins each estimate with the highest-scoring summary of its
// address (an address has one per address type, nearly always just one).
const pointsFrom = ` FROM bssid_estimates e
	LEFT JOIN device_summary d ON d.mac = e.bssid AND NOT EXISTS (
		SELECT 1 FROM device_summary x WHERE x.mac = d.mac
			AND (x.score > d.score OR (x.score = d.score AND x.addr_type < d.addr_type)))`

// AllRegions is the region of the TypeEvidence chunk.
const AllRegions = "all"

// Chunk names one loadable part of the map.
type Chunk struct {
	Region string // "row_col" on the grid, or AllRegions
	Type   PointType
}

func (c Chunk) String() string { return c.Region + ":" + string(c.Type) }

// ParseChunk reads Chunk's String form.
func ParseChunk(s string) (Chunk, error) {
	region, typ, ok := strings.Cut(s, ":")
	c := Chunk{Region: region, Type: PointType(typ)}
	if !ok {
		return c, errors.New("chunk must look like region:type")
	}
	switch c.Type {
	case TypeEvidence:
		if region != AllRegions {
			return c, fmt.Errorf("type %s is only served for region %q", TypeEvidence, AllRegions)
		}
		return c, nil
	case TypeAP, TypeStation, TypeBLE, TypeOther:
		_, _, err := c.cell()
		return c, err
	}
	return c, fmt.Errorf("unknown type %q", typ)
}

func (c Chunk) cell() (row, col int, err error) {
	r, l, ok := strings.Cut(c.Region, "_")
	row, err1 := strconv.Atoi(r)
	col, err2 := strconv.Atoi(l)
	if !ok || err1 != nil || err2 != nil {
		return 0, 0, errors.New("region must look like row_col")
	}
	return row, col, nil
}

// ChunkInfo describes a chunk without its devices.
type ChunkInfo struct {
	Chunk
	Count int
	// Version changes whenever anything shown about the chunk's devices
	// may have, so a viewer reloads only what is out of date.
	Version string
}

// VendorCount is how many mapped devices one IEEE vendor has.
type VendorCount struct {
	Vendor string
	Count  int
}

// RegionIndex lists every chunk of the map.
type RegionIndex struct {
	Chunks  []ChunkInfo
	Vendors []VendorCount // most devices first
	Total   int
	// Bounds of every mapped position; meaningless when Total is 0.
	MinLat, MinLon, MaxLat, MaxLon float64
}

// Regions lists every chunk with its size and version.
func (s *Store) Regions() (*RegionIndex, error) {
	rows, err := s.rd.Query(`SELECT e.bssid, e.center_lat, e.center_lon, ` + regionRow + `, ` + regionCol + `, ` + pointType + `,
		e.updated_at, e.observations, COALESCE(d.vendor,''), COALESCE(d.updated_at,0), COALESCE(d.captures,0),
		COALESCE(d.score,0), COALESCE(d.following,0)` + pointsFrom)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	type acc struct {
		count   int
		version uint64
	}
	out := &RegionIndex{}
	chunks := map[Chunk]*acc{}
	vendors := map[string]int{}
	for rows.Next() {
		var (
			bssid, typ, vendor                                     string
			lat, lon                                               float64
			row, col                                               int
			updated, observations, dUpdated, captures, score, foll int64
		)
		if err := rows.Scan(&bssid, &lat, &lon, &row, &col, &typ, &updated, &observations, &vendor, &dUpdated,
			&captures, &score, &foll); err != nil {
			return nil, err
		}
		c := Chunk{Region: AllRegions, Type: PointType(typ)}
		if c.Type != TypeEvidence {
			c.Region = strconv.Itoa(row) + "_" + strconv.Itoa(col)
		}
		a := chunks[c]
		if a == nil {
			a = &acc{}
			chunks[c] = a
		}
		a.count++
		// XOR of one hash per device, so row order does not matter. The
		// position is included because the times only have 1 s resolution.
		h := fnv.New64a()
		fmt.Fprint(h, bssid, '|', lat, '|', lon, '|', updated, '|', observations, '|', dUpdated, '|', captures, '|', score, '|', foll)
		a.version ^= h.Sum64()
		if vendor != "" {
			vendors[vendor]++
		}
		if out.Total == 0 {
			out.MinLat, out.MaxLat, out.MinLon, out.MaxLon = lat, lat, lon, lon
		}
		out.MinLat, out.MaxLat = min(out.MinLat, lat), max(out.MaxLat, lat)
		out.MinLon, out.MaxLon = min(out.MinLon, lon), max(out.MaxLon, lon)
		out.Total++
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	for c, a := range chunks {
		out.Chunks = append(out.Chunks, ChunkInfo{Chunk: c, Count: a.count, Version: strconv.FormatUint(a.version, 36)})
	}
	sort.Slice(out.Chunks, func(i, j int) bool { return out.Chunks[i].String() < out.Chunks[j].String() })
	for v, n := range vendors {
		out.Vendors = append(out.Vendors, VendorCount{v, n})
	}
	sort.Slice(out.Vendors, func(i, j int) bool {
		a, b := out.Vendors[i], out.Vendors[j]
		return a.Count > b.Count || a.Count == b.Count && a.Vendor < b.Vendor
	})
	return out, nil
}

// ChunkPoints returns the devices of each requested chunk. A chunk that no
// longer has any devices is present and empty.
func (s *Store) ChunkPoints(chunks []Chunk) (map[Chunk][]MapPoint, error) {
	out := make(map[Chunk][]MapPoint, len(chunks))
	types := map[string][]any{} // region -> the types wanted there
	for _, c := range chunks {
		if _, dup := out[c]; dup {
			continue
		}
		out[c] = nil
		types[c.Region] = append(types[c.Region], string(c.Type))
	}
	for region, want := range types {
		where, args := ` WHERE `, []any{}
		if region != AllRegions {
			row, col, err := Chunk{Region: region}.cell()
			if err != nil {
				return nil, err
			}
			where += regionRow + ` = ? AND ` + regionCol + ` = ? AND `
			args = append(args, row, col)
		}
		where += `(` + pointType + `) IN (?` + strings.Repeat(`,?`, len(want)-1) + `)`
		err := s.eachPoint(where, append(args, want...), func(p MapPoint, t PointType) bool {
			c := Chunk{Region: region, Type: t}
			out[c] = append(out[c], p)
			return true
		})
		if err != nil {
			return nil, err
		}
	}
	for c, pts := range out {
		if err := s.fillLiveSources(pts); err != nil {
			return nil, err
		}
		out[c] = pts
	}
	return out, nil
}

// SearchPoints returns up to limit mapped devices anywhere whose vendor
// contains vendor and whose address, SSID, name, vendor, brand, class or
// tags contain q, ignoring ASCII case. more reports that there were others.
func (s *Store) SearchPoints(q, vendor string, limit int) (pts []MapPoint, more bool, err error) {
	q, vendor = strings.ToLower(q), strings.ToLower(vendor)
	where, args := ` WHERE 1`, []any{}
	if vendor != "" {
		where += ` AND d.vendor LIKE ? ESCAPE '\'`
		args = append(args, likeContains(vendor))
	}
	if q != "" {
		// Names and tags are inside details, so this is only a first
		// sieve: details holds much else, and the callback decides. JSON
		// may have escaped characters of q (& becomes &).
		quoted, _ := json.Marshal(q)
		where += ` AND (e.bssid LIKE ? ESCAPE '\' OR e.ssid LIKE ? ESCAPE '\' OR e.classification LIKE ? ESCAPE '\'
			OR d.vendor LIKE ? ESCAPE '\' OR d.brand LIKE ? ESCAPE '\' OR d.class LIKE ? ESCAPE '\'
			OR d.details LIKE ? ESCAPE '\')`
		for i := 0; i < 6; i++ {
			args = append(args, likeContains(q))
		}
		args = append(args, likeContains(string(quoted[1:len(quoted)-1])))
	}
	err = s.eachPoint(where, args, func(p MapPoint, _ PointType) bool {
		if q != "" && !p.matches(q) {
			return true
		}
		if len(pts) == limit {
			more = true
			return false
		}
		pts = append(pts, p)
		return true
	})
	if err != nil {
		return nil, false, err
	}
	return pts, more, s.fillLiveSources(pts)
}

func likeContains(s string) string {
	return `%` + strings.NewReplacer(`\`, `\\`, `%`, `\%`, `_`, `\_`).Replace(s) + `%`
}

func (p *MapPoint) matches(lowerQ string) bool {
	for _, v := range append([]string{p.BSSID, p.SSID, p.Name, p.Vendor, p.Brand, p.Classification}, p.Tags...) {
		if strings.Contains(strings.ToLower(v), lowerQ) {
			return true
		}
	}
	return false
}

// MapPoints returns every position estimate with its device information.
func (s *Store) MapPoints() ([]MapPoint, error) {
	var out []MapPoint
	err := s.eachPoint(``, nil, func(p MapPoint, _ PointType) bool {
		out = append(out, p)
		return true
	})
	if err != nil {
		return nil, err
	}
	return out, s.fillLiveSources(out)
}
