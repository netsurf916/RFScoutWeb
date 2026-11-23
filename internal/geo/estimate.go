// Package geo estimates where a BSSID is likely located from the set of
// receiver positions (and, when available, RSSI) at which it was heard.
//
// This is deliberately not authoritative: it estimates where the
// transmitter probably is from noisy receiver GPS fixes and an
// uncalibrated path-loss model. Treat the result as a lead to
// investigate, not a verified transmitter location.
//
// An Estimate carries two different sizes, which answer different
// questions:
//
//   - RadiusMeters is the observed footprint: the circle around the
//     center that holds where the BSSID was mostly heard (three quarters
//     of its signal-weighted sightings). This is what the map draws.
//   - UncertaintyMeters is how far off the center itself might be: the
//     fit's residual-scaled position error for a multilateration solve,
//     or the RSSI-implied range of the strongest sighting otherwise.
//
// The previous estimator drew the formal (JᵀJ)⁻¹ position uncertainty
// as the circle. That number was not scaled by the fit's residuals and
// blew up for a few nearly collinear sightings along one street, so the
// map showed circles up to 300 m across around sightings that all sat
// within a few tens of meters of the center.
package geo

import (
	"math"
	"sort"
)

// Version identifies the estimator's algorithm and constants. The store
// recomputes every cached estimate when it differs from the version the
// cache was built with, so bump it whenever a change here would change
// any stored estimate.
const Version = 2

// Sample is one geotagged observation of a BSSID: the receiver's position
// when it heard it, and the signal strength if known.
type Sample struct {
	Lat, Lon float64
	RSSI     *int // nil if this observation didn't carry an RSSI
}

// Estimate is the resulting position estimate for one BSSID.
type Estimate struct {
	Lat, Lon float64
	// RadiusMeters is the observed footprint (see the package comment),
	// never less than minRadiusMeters.
	RadiusMeters float64
	// UncertaintyMeters is the estimated error of Lat/Lon (see the
	// package comment), never less than minRadiusMeters.
	UncertaintyMeters float64
	// Method is MethodMultilateration when enough RSSI-bearing samples
	// with enough geographic spread were available to fit a path-loss
	// model; MethodWeightedCentroid when RSSI exists but too few or too
	// tightly clustered samples to fit one; MethodCentroid when no
	// sample carried RSSI; or MethodRejected when the data is not
	// explained by any single fixed point - in that case the other
	// fields are meaningless and should not be used.
	Method string
}

const (
	MethodMultilateration  = "multilateration"
	MethodWeightedCentroid = "weighted-centroid"
	MethodCentroid         = "centroid"
	// MethodRejected marks an Estimate that was deliberately not
	// computed because the sightings rule out one fixed transmitter (see
	// rejectAbsResidualM and maxFootprintM). Something riding along with
	// the receiver is the most likely explanation.
	MethodRejected = "rejected"
)

const (
	// refRSSIAt1m and pathLossExponent are the log-distance path-loss
	// prior, rssi = P0 - 10 n log10(d). They were chosen against the
	// live data (2026-11-22): 108 BSSIDs whose strongest sightings
	// (>= -50 dBm, within 25 m of each other) pin down where they are,
	// estimated again from only their weaker or partial sightings. The
	// old -40 dBm / n=2.5 pair was among the worst of the grid tried;
	// -50 / 2.0 was among the best, and the neighbors (-45..-55,
	// n 1.8..2.2) were within a few meters of it, so these are not
	// finely tuned. P0 is fitted per BSSID (see txPowerSigmaDB), since
	// transmit power and antennas vary a lot between devices.
	refRSSIAt1m      = -50.0
	pathLossExponent = 2.0

	// shadowingSigmaDB is the assumed RSSI scatter around the model. The
	// same data shows about 9 dB; it only sets the scale of the residuals
	// against the two priors below and the robust loss.
	shadowingSigmaDB = 7.0
	// txPowerSigmaDB is the prior spread of a BSSID's P0 around
	// refRSSIAt1m. A free P0 lets a quiet BLE tag and a loud outdoor AP
	// both fit, without letting P0 trade off freely against distance
	// when the geometry is weak.
	txPowerSigmaDB = 6.0
	// positionPriorSigmaM is a weak prior pulling the solution toward the
	// RSSI-weighted centroid of the sightings. It regularizes collinear
	// geometry (every sighting on one street), where the perpendicular
	// offset is otherwise undetermined and the fit can wander off to
	// either side; with good geometry the data overwhelms it.
	positionPriorSigmaM = 30.0
	// huberK is the robust-loss threshold, in units of shadowingSigmaDB:
	// residuals beyond it count linearly instead of quadratically, so a
	// few multipath outliers cannot drag the fit. It replaces the old
	// iterative MAD sigma-clipping.
	huberK = 1.5

	// centroidGammaDB weights the centroid by 10^((rssi-max)/(10*gamma)),
	// so a sighting 12.5 dB weaker than the strongest counts a tenth as
	// much. It seeds the solve and centers the position prior, and is
	// the estimate itself for MethodWeightedCentroid.
	centroidGammaDB = 1.25

	// footprintQuantile and footprintGammaDB define RadiusMeters: the
	// smallest radius around the center holding this share of the
	// sightings' total weight, with weights 10^((rssi-max)/(10*gamma)).
	// Weighting by signal keeps a long tail of faint far-off sightings
	// from inflating the circle for a well-observed AP, while a sparse
	// one (three sightings along a street) gets a circle about as wide as
	// those sightings. Sightings without RSSI get a small fixed weight.
	// 0.75 rather than 0.9: on the live data 0.9 nearly always reached
	// the farthest of a few sightings and roughly doubled the circles of
	// well-observed APs, while 0.75 still holds the true position about
	// as often (see the README).
	footprintQuantile = 0.75
	footprintGammaDB  = 2.0
	noRSSIWeight      = 1e-3
	// rejectFootprintQuantile is the wider footprint maxFootprintM is
	// checked against.
	rejectFootprintQuantile = 0.9

	minRangingSamples   = 3
	minRangingSpreadM   = 5.0
	maxSolverIterations = 100
	maxIRLSPasses       = 4
	convergenceMeters   = 0.05

	// dedupePrecision rounds lat/lon to ~0.11 m before grouping repeat
	// observations at the same position (6 decimal degrees). RFScout's
	// GPS updates far slower than its packet capture rate, so many
	// consecutive sightings legitimately share one GPS fix verbatim;
	// without this they're double-counted as independent spatial
	// evidence, which biases the fit toward whichever position happened
	// to get repeated most.
	dedupePrecision = 1e6

	// minRadiusMeters floors both RadiusMeters and UncertaintyMeters:
	// neither RFScout firmware nor this server captures per-fix GPS
	// accuracy yet, so nothing here can claim better precision than a
	// consumer GPS fix.
	minRadiusMeters = 10.0
	// maxUncertaintyMeters caps UncertaintyMeters for the centroid
	// methods, where it comes from one weak sighting's implied range.
	maxUncertaintyMeters = 500.0

	// rejectAbsResidualM and rejectResidualRatio reject a fit whose
	// average miss against the RSSI-implied distances is large both in
	// absolute terms and relative to those distances. A confirmed
	// non-stationary BSSID missed by 1670 m on an implied distance of
	// 47 m; legitimate fits miss by well under half of theirs.
	rejectAbsResidualM  = 100.0
	rejectResidualRatio = 3.0

	// maxFootprintM rejects a BSSID whose signal-weighted footprint (at
	// rejectFootprintQuantile) is wider than one fixed 2.4 GHz
	// transmitter plausibly covers for an ESP32 receiver. Unlike raw span, a rural AP heard faintly from far
	// away is not caught by this, because its far sightings carry little
	// weight; something heard well across kilometers is. On the live
	// data (2026-11-22) this catches BLE trackers, phone and car
	// hotspots heard strongly across 1-9 km of driving (the free P0 lets
	// the residual check above explain those as one loud transmitter),
	// while touching 0.2% of the BSSIDs the old estimator mapped.
	maxFootprintM = 400.0
)

// EstimatePosition computes a position estimate from samples. It never
// returns an error; with zero samples it returns the zero Estimate.
//
// Repeat observations at the exact same position (see dedupeByPosition)
// are collapsed and weighted equally with everything else, not weighted
// by how many raw samples they represent: count weighting was tried and
// let a heavily repeated but wrong cluster (a following vehicle idling
// near the receiver) pull the fit toward itself.
func EstimatePosition(samples []Sample) Estimate {
	samples = dedupeByPosition(samples)
	n := len(samples)
	if n == 0 {
		return Estimate{}
	}

	var sumLat, sumLon float64
	for _, s := range samples {
		sumLat += s.Lat
		sumLon += s.Lon
	}
	originLat := sumLat / float64(n)
	originLon := sumLon / float64(n)
	metersPerDegLat, metersPerDegLon := metersPerDegree(originLat)

	pts := make([]point, n)
	var ranging []point
	maxRSSI := math.Inf(-1)
	for i, s := range samples {
		pts[i] = point{x: (s.Lon - originLon) * metersPerDegLon, y: (s.Lat - originLat) * metersPerDegLat}
		if s.RSSI != nil {
			pts[i].rssi, pts[i].hasRSSI = float64(*s.RSSI), true
			ranging = append(ranging, pts[i])
			maxRSSI = math.Max(maxRSSI, pts[i].rssi)
		}
	}

	est := Estimate{Method: MethodCentroid}
	var x, y float64 // the origin is the plain centroid
	if len(ranging) > 0 {
		x, y = weightedCentroid(ranging, maxRSSI)
		est.Method = MethodWeightedCentroid
		est.UncertaintyMeters = rssiToDistanceMeters(maxRSSI, refRSSIAt1m)
	}
	if len(ranging) >= minRangingSamples && hasSpread(ranging, minRangingSpreadM) {
		if fit, ok := solve(ranging, x, y); ok {
			if !fit.wellExplained() {
				return Estimate{Method: MethodRejected}
			}
			x, y = fit.x, fit.y
			est.Method = MethodMultilateration
			est.UncertaintyMeters = fit.uncertainty
		}
	}

	if footprint(pts, x, y, maxRSSI, rejectFootprintQuantile) > maxFootprintM {
		return Estimate{Method: MethodRejected}
	}
	est.RadiusMeters = footprint(pts, x, y, maxRSSI, footprintQuantile)
	if est.Method != MethodMultilateration {
		// Without a fit, the center can be off by the strongest
		// sighting's implied range in an unknown direction, or by the
		// spread of the sightings themselves, whichever is larger.
		est.UncertaintyMeters = math.Min(math.Max(est.UncertaintyMeters, est.RadiusMeters), maxUncertaintyMeters)
	}
	est.RadiusMeters = math.Max(est.RadiusMeters, minRadiusMeters)
	est.UncertaintyMeters = math.Max(est.UncertaintyMeters, minRadiusMeters)
	est.Lat = originLat + y/metersPerDegLat
	est.Lon = originLon + x/metersPerDegLon
	return est
}

// dedupeByPosition collapses samples that share the same GPS fix
// (rounded to dedupePrecision) into one, averaging RSSI across the
// group when present. See the dedupePrecision comment for why.
func dedupeByPosition(samples []Sample) []Sample {
	type key struct{ lat, lon int64 }
	type group struct {
		lat, lon  float64
		rssiSum   int
		rssiCount int
	}
	groups := make(map[key]*group)
	var order []key

	for _, s := range samples {
		k := key{int64(math.Round(s.Lat * dedupePrecision)), int64(math.Round(s.Lon * dedupePrecision))}
		g, ok := groups[k]
		if !ok {
			g = &group{lat: s.Lat, lon: s.Lon}
			groups[k] = g
			order = append(order, k)
		}
		if s.RSSI != nil {
			g.rssiSum += *s.RSSI
			g.rssiCount++
		}
	}

	out := make([]Sample, 0, len(order))
	for _, k := range order {
		g := groups[k]
		s := Sample{Lat: g.lat, Lon: g.lon}
		if g.rssiCount > 0 {
			v := g.rssiSum / g.rssiCount
			s.RSSI = &v
		}
		out = append(out, s)
	}
	return out
}

// rssiToDistanceMeters inverts the path-loss model for transmit power p0,
// clamped to [1 m, 5 km].
func rssiToDistanceMeters(rssi, p0 float64) float64 {
	d := math.Pow(10, (p0-rssi)/(10*pathLossExponent))
	return math.Min(math.Max(d, 1), 5000)
}

func metersPerDegree(atLat float64) (perLat, perLon float64) {
	const metersPerDegLatConst = 111320.0
	perLat = metersPerDegLatConst
	perLon = metersPerDegLatConst * math.Cos(atLat*math.Pi/180)
	return perLat, perLon
}

// point is one deduplicated sighting in a local tangent plane (meters).
type point struct {
	x, y    float64
	rssi    float64
	hasRSSI bool
}

func signalWeight(rssi, maxRSSI, gammaDB float64) float64 {
	return math.Pow(10, (rssi-maxRSSI)/(10*gammaDB))
}

func weightedCentroid(ranging []point, maxRSSI float64) (x, y float64) {
	var wsum float64
	for _, p := range ranging {
		w := signalWeight(p.rssi, maxRSSI, centroidGammaDB)
		x += w * p.x
		y += w * p.y
		wsum += w
	}
	return x / wsum, y / wsum
}

func hasSpread(ranging []point, minSpreadM float64) bool {
	minX, maxX := math.Inf(1), math.Inf(-1)
	minY, maxY := math.Inf(1), math.Inf(-1)
	for _, p := range ranging {
		minX, maxX = math.Min(minX, p.x), math.Max(maxX, p.x)
		minY, maxY = math.Min(minY, p.y), math.Max(maxY, p.y)
	}
	return (maxX-minX) > minSpreadM || (maxY-minY) > minSpreadM
}

// footprint returns the smallest distance from (x, y) within which
// quantile of the sightings' signal weight lies.
func footprint(pts []point, x, y, maxRSSI, quantile float64) float64 {
	type distWeight struct{ d, w float64 }
	v := make([]distWeight, len(pts))
	var total float64
	for i, p := range pts {
		w := noRSSIWeight
		if math.IsInf(maxRSSI, -1) {
			w = 1 // no sample has RSSI: plain quantile
		} else if p.hasRSSI {
			w = signalWeight(p.rssi, maxRSSI, footprintGammaDB)
		}
		v[i] = distWeight{math.Hypot(p.x-x, p.y-y), w}
		total += w
	}
	sort.Slice(v, func(i, j int) bool { return v[i].d < v[j].d })
	var acc float64
	for _, e := range v {
		acc += e.w
		if acc >= quantile*total*(1-1e-12) {
			return e.d
		}
	}
	return v[len(v)-1].d
}

// fitResult is a converged path-loss fit in the local tangent plane.
type fitResult struct {
	x, y, p0    float64
	uncertainty float64 // residual-scaled 1-sigma position error, meters
	points      []point
}

// wellExplained reports whether the fit's average miss against the
// RSSI-implied distances (under its own fitted P0) is small enough to
// trust as one fixed point; false is a positive finding that the data
// rules one out.
func (f fitResult) wellExplained() bool {
	var sumAbsResid, sumImplied float64
	for _, p := range f.points {
		implied := rssiToDistanceMeters(p.rssi, f.p0)
		sumAbsResid += math.Abs(math.Hypot(f.x-p.x, f.y-p.y) - implied)
		sumImplied += implied
	}
	n := float64(len(f.points))
	meanAbsResid, meanImplied := sumAbsResid/n, sumImplied/n
	return !(meanAbsResid > rejectAbsResidualM && meanAbsResid > rejectResidualRatio*meanImplied)
}

// solve fits (x, y, P0) to rssi_i = P0 - 10 n log10(d_i) in the RSSI
// domain, where shadowing is roughly Gaussian in dB, by
// Levenberg-Marquardt with Huber reweighting, a Gaussian prior on P0
// around refRSSIAt1m and on the position around the weighted centroid
// (px, py). Distances under 1 m are clamped. It returns ok=false if the
// normal equations are singular or the solve diverges.
func solve(points []point, px, py float64) (fitResult, bool) {
	const ln10 = 2.302585092994046
	k := 10 * pathLossExponent / ln10
	sigma := shadowingSigmaDB
	x, y, p0 := px, py, refRSSIAt1m
	weights := make([]float64, len(points))
	for i := range weights {
		weights[i] = 1
	}

	residual := func(p point, x, y, p0 float64) (r, dist float64) {
		dist = math.Max(math.Hypot(x-p.x, y-p.y), 1)
		return (p.rssi - (p0 - 10*pathLossExponent*math.Log10(dist))) / sigma, dist
	}
	cost := func(x, y, p0 float64) float64 {
		var c float64
		for i, p := range points {
			r, _ := residual(p, x, y, p0)
			c += weights[i] * r * r
		}
		c += ((x-px)*(x-px) + (y-py)*(y-py)) / (positionPriorSigmaM * positionPriorSigmaM)
		c += (p0 - refRSSIAt1m) * (p0 - refRSSIAt1m) / (txPowerSigmaDB * txPowerSigmaDB)
		return c
	}
	// normal returns JᵀWJ (with priors) and the gradient JᵀWr at the
	// current (x, y, p0).
	normal := func() (h [3][3]float64, g [3]float64) {
		for i, p := range points {
			r, dist := residual(p, x, y, p0)
			var j [3]float64
			if dist > 1 {
				d2 := dist * dist
				j[0], j[1] = k*(x-p.x)/d2/sigma, k*(y-p.y)/d2/sigma
			}
			j[2] = -1 / sigma
			for a := 0; a < 3; a++ {
				g[a] += weights[i] * j[a] * r
				for b := 0; b < 3; b++ {
					h[a][b] += weights[i] * j[a] * j[b]
				}
			}
		}
		sp := positionPriorSigmaM * positionPriorSigmaM
		h[0][0] += 1 / sp
		h[1][1] += 1 / sp
		g[0] += (x - px) / sp
		g[1] += (y - py) / sp
		st := txPowerSigmaDB * txPowerSigmaDB
		h[2][2] += 1 / st
		g[2] += (p0 - refRSSIAt1m) / st
		return h, g
	}

	for pass := 0; pass < maxIRLSPasses; pass++ {
		lambda := 1e-3
		cur := cost(x, y, p0)
		for it := 0; it < maxSolverIterations; it++ {
			h, g := normal()
			for a := 0; a < 3; a++ {
				h[a][a] *= 1 + lambda
			}
			delta, ok := solve3(h, g)
			if !ok {
				return fitResult{}, false
			}
			nx, ny, np0 := x-delta[0], y-delta[1], p0-delta[2]
			if next := cost(nx, ny, np0); next < cur {
				step := math.Hypot(nx-x, ny-y)
				x, y, p0, cur = nx, ny, np0, next
				lambda = math.Max(lambda/10, 1e-9)
				if step < convergenceMeters {
					break
				}
			} else if lambda *= 10; lambda > 1e8 {
				break
			}
		}
		for i, p := range points {
			r, _ := residual(p, x, y, p0)
			if a := math.Abs(r); a > huberK {
				weights[i] = huberK / a
			} else {
				weights[i] = 1
			}
		}
	}
	if math.IsNaN(x) || math.IsNaN(y) || math.IsNaN(p0) {
		return fitResult{}, false
	}

	// Position covariance: the xy block of (JᵀWJ)⁻¹, scaled by the
	// reduced chi-square when the residuals are larger than sigma
	// assumes, so a poor fit reports a correspondingly poor position.
	h, _ := normal()
	cov, ok := invert3(h)
	if !ok {
		return fitResult{}, false
	}
	var chi2 float64
	for i, p := range points {
		r, _ := residual(p, x, y, p0)
		chi2 += weights[i] * r * r
	}
	scale := 1.0
	if dof := float64(len(points) - 3); dof > 0 {
		scale = math.Max(1, chi2/dof)
	}
	unc := math.Sqrt(math.Max(cov[0][0]+cov[1][1], 0) * scale)
	return fitResult{x: x, y: y, p0: p0, uncertainty: unc, points: points}, true
}

// solve3 solves the 3x3 system a·x = b by Gaussian elimination with
// partial pivoting.
func solve3(a [3][3]float64, b [3]float64) ([3]float64, bool) {
	var x [3]float64
	for i := 0; i < 3; i++ {
		p := i
		for j := i + 1; j < 3; j++ {
			if math.Abs(a[j][i]) > math.Abs(a[p][i]) {
				p = j
			}
		}
		a[i], a[p] = a[p], a[i]
		b[i], b[p] = b[p], b[i]
		if math.Abs(a[i][i]) < 1e-15 {
			return x, false
		}
		for j := i + 1; j < 3; j++ {
			f := a[j][i] / a[i][i]
			for c := i; c < 3; c++ {
				a[j][c] -= f * a[i][c]
			}
			b[j] -= f * b[i]
		}
	}
	for i := 2; i >= 0; i-- {
		s := b[i]
		for c := i + 1; c < 3; c++ {
			s -= a[i][c] * x[c]
		}
		x[i] = s / a[i][i]
	}
	return x, true
}

func invert3(a [3][3]float64) ([3][3]float64, bool) {
	var inv [3][3]float64
	for c := 0; c < 3; c++ {
		var e [3]float64
		e[c] = 1
		col, ok := solve3(a, e)
		if !ok {
			return inv, false
		}
		for r := 0; r < 3; r++ {
			inv[r][c] = col[r]
		}
	}
	return inv, true
}

// HaversineMeters returns the great-circle distance between two points in
// meters.
func HaversineMeters(lat1, lon1, lat2, lon2 float64) float64 {
	const earthRadiusM = 6371000.0
	toRad := func(d float64) float64 { return d * math.Pi / 180 }
	dLat := toRad(lat2 - lat1)
	dLon := toRad(lon2 - lon1)
	a := math.Sin(dLat/2)*math.Sin(dLat/2) +
		math.Cos(toRad(lat1))*math.Cos(toRad(lat2))*math.Sin(dLon/2)*math.Sin(dLon/2)
	c := 2 * math.Atan2(math.Sqrt(a), math.Sqrt(1-a))
	return earthRadiusM * c
}

// EstimateCentroid places a long-range transmitter (a LoRa node heard
// kilometers away) at the signal-weighted centroid of where it was heard.
// EstimatePosition's path-loss prior and its 400 m footprint rejection are
// calibrated for 2.4 GHz and would reject such a transmitter outright, so
// this uses only the weighting: the center leans toward the strongest
// sightings, and RadiusMeters is the same signal-weighted footprint.
// Nothing is ever rejected. With zero samples it returns the zero Estimate.
func EstimateCentroid(samples []Sample) Estimate {
	samples = dedupeByPosition(samples)
	n := len(samples)
	if n == 0 {
		return Estimate{}
	}
	var sumLat, sumLon float64
	for _, s := range samples {
		sumLat += s.Lat
		sumLon += s.Lon
	}
	originLat, originLon := sumLat/float64(n), sumLon/float64(n)
	perLat, perLon := metersPerDegree(originLat)
	pts := make([]point, n)
	var ranging []point
	maxRSSI := math.Inf(-1)
	for i, s := range samples {
		pts[i] = point{x: (s.Lon - originLon) * perLon, y: (s.Lat - originLat) * perLat}
		if s.RSSI != nil {
			pts[i].rssi, pts[i].hasRSSI = float64(*s.RSSI), true
			ranging = append(ranging, pts[i])
			maxRSSI = math.Max(maxRSSI, pts[i].rssi)
		}
	}
	est := Estimate{Method: MethodCentroid}
	var x, y float64
	if len(ranging) > 0 {
		x, y = weightedCentroid(ranging, maxRSSI)
		est.Method = MethodWeightedCentroid
	}
	est.RadiusMeters = math.Max(footprint(pts, x, y, maxRSSI, footprintQuantile), minRadiusMeters)
	est.UncertaintyMeters = est.RadiusMeters
	est.Lat = originLat + y/perLat
	est.Lon = originLon + x/perLon
	return est
}
