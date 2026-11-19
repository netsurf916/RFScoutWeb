// Package geo estimates where a BSSID is likely located from the set of
// receiver positions (and, when available, RSSI) at which it was heard.
//
// This is deliberately not authoritative: it estimates where the
// *receiver* probably was relative to the transmitter, from noisy
// receiver GPS fixes and an uncalibrated path-loss model. Treat
// RadiusMeters as a rough uncertainty indicator, not a confidence
// interval, and the whole estimate as a lead to investigate, not a
// verified transmitter location.
package geo

import (
	"math"
	"sort"
)

// Sample is one geotagged observation of a BSSID: the receiver's position
// when it heard it, and the signal strength if known.
type Sample struct {
	Lat, Lon float64
	RSSI     *int // nil if this observation didn't carry an RSSI
}

// Estimate is the resulting position estimate for one BSSID.
type Estimate struct {
	Lat, Lon     float64
	RadiusMeters float64
	// Method is "multilateration" when enough RSSI-bearing samples with
	// enough geographic spread were available to solve for a position via
	// weighted nonlinear least squares over a log-distance path-loss
	// model; "centroid" when it fell back to the mean receiver position
	// (no usable RSSI, or all samples too close together to usefully
	// constrain a solve); or MethodRejected when a fit was attempted but
	// the data demonstrably isn't explained by any single fixed point -
	// in that case Lat/Lon/RadiusMeters are meaningless and should not
	// be used.
	Method string
}

// MethodRejected marks an Estimate that was deliberately not computed:
// enough RSSI-bearing samples existed to attempt multilateration, but
// the best fit still missed by far more than the RSSI itself implied it
// should (see rejectAbsResidualM/rejectResidualRatio) - the data isn't
// explained by any single fixed point, which is a stronger, different
// conclusion than "not enough information to tell" (that case falls
// back to the centroid instead). Something riding along with the
// receiver is the most likely explanation, but this doesn't claim to
// know why, only that no fixed-point position estimate is trustworthy.
const MethodRejected = "rejected"

const (
	// refRSSIAt1m and pathLossExponent are rough, uncalibrated defaults
	// for a 2.4 GHz Wi-Fi AP in a mixed indoor/outdoor environment. Real
	// values vary a lot by hardware and surroundings; nothing here claims
	// precision beyond "better than assuming every receiver fix was
	// equally close."
	refRSSIAt1m      = -40.0
	pathLossExponent = 2.5

	minRangingSamples   = 3
	minRangingSpreadM   = 5.0
	maxGaussNewtonIters = 50
	convergenceMeters   = 0.05
	lmDamping           = 1e-3
	fallbackRadiusM     = 25.0

	// dedupePrecision rounds lat/lon to ~0.11 m before grouping repeat
	// observations at the same position (6 decimal degrees). RFScout's
	// GPS updates far slower than its packet capture rate, so many
	// consecutive sightings legitimately share one GPS fix verbatim;
	// without this they're double-counted as independent spatial
	// evidence, which both biases the fit toward whichever position
	// happened to get repeated most and makes the reported uncertainty
	// artificially - and wrongly - tight.
	dedupePrecision = 1e6

	// minRadiusMeters is a floor on the reported uncertainty, not a
	// calibrated value: neither RFScout firmware nor this server
	// captures per-fix GPS accuracy yet (see the README), so nothing
	// here has grounds to claim better precision than a basic consumer
	// GPS fix's own inherent error. Remove or tighten this once real
	// accuracy data exists to weight by instead.
	minRadiusMeters = 10.0

	// rejectAbsResidualM and rejectResidualRatio gate MethodRejected.
	// Both must hold: the fit's average miss must be large in absolute
	// terms (not just "large for a very strong signal") AND large
	// relative to what the RSSI itself implied the distance should be.
	// Validated against a real capture: every legitimate fit missed by
	// 5-11m, itself well under half of its own implied distance; one
	// clearly-not-stationary case missed by 1670m on an implied distance
	// of 47m - a 35x ratio. These thresholds sit with a wide margin
	// above the legitimate range and far below the confirmed-bad one.
	rejectAbsResidualM  = 100.0
	rejectResidualRatio = 3.0

	// maxTrustworthyRadiusM rejects an estimate outright rather than
	// plotting it with a barely-meaningful "could be anywhere in here"
	// circle. A small sample count can converge with deceptively small
	// *residuals* (too few points to contradict each other) while still
	// being geometrically underdetermined - confirmed against real pcap
	// import data, where several multilateration fits "succeeded" with
	// good residuals but 500m-2400m radii, almost certainly nearby
	// traffic briefly in range rather than a real nearby fixed AP. This
	// applies uniformly to both methods: real Wi-Fi/BLE range tops out
	// in the low hundreds of meters regardless of how the estimate was
	// computed. In that same dataset this trimmed about 12% of the
	// multilateration tail (median was 34m; the excluded ones ranged
	// into the thousands) while barely touching centroid estimates,
	// which were already mostly tight. A judgment call like the other
	// thresholds here, not a calibrated value.
	maxTrustworthyRadiusM = 150.0

	// sigmaClipK and maxClipIterations gate iterative outlier trimming
	// (clipOutliers): a point whose residual exceeds sigmaClipK times
	// the current median absolute deviation (MAD) of residuals - a
	// robust analog of standard deviation that isn't itself skewed by
	// the outliers it's trying to find - is excluded, and the fit is
	// redone on what's left. 2.5 is a conventional choice in robust
	// statistics. Validated against real data: this only trims genuine
	// stragglers from an already-mostly-consistent fit (one confirmed-
	// good AP tightened from ~10m to ~3.8m mean residual after excluding
	// 72 of 241 points); it does not rescue a uniformly-inconsistent fit
	// (a confirmed non-stationary BSSID excluded 0 of 227 points - there
	// was no consistent majority to separate from) or a uniformly-sparse
	// one (excluded 0 of 7 - nothing about those points disagreed with
	// each other, the problem was never noise). The wellExplained-ratio
	// and max-radius checks still do the actual accept/reject work on
	// whatever the clipping settles on; this only feeds them cleaner
	// data when there is any contamination to clean.
	sigmaClipK         = 2.5
	maxClipIterations  = 5
)

// EstimatePosition computes a position estimate from samples. It never
// returns an error; with zero samples it returns the zero Estimate.
//
// Repeat observations at the exact same position (see dedupeByPosition)
// are collapsed and weighted equally with everything else, not weighted
// by how many raw samples they represent. That was tried - count as an
// explicit weight in both the position solve and the outlier-detection
// step - and reverted after it broke a confirmed non-stationary BSSID:
// a heavily-repeated-but-still-wrong cluster (e.g. a following vehicle
// idling near the receiver at a stop) got enough leverage to pull the
// fit toward itself and make the genuinely contradictory points look
// like the outliers. Properly accounting for repeat observations needs
// more care than a raw count multiplier; until then, equal weight per
// distinct position is the safer default.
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
	centroidLat := sumLat / float64(n)
	centroidLon := sumLon / float64(n)

	metersPerDegLat, metersPerDegLon := metersPerDegree(centroidLat)

	var ranging []rangingPoint
	for _, s := range samples {
		if s.RSSI == nil {
			continue
		}
		x := (s.Lon - centroidLon) * metersPerDegLon
		y := (s.Lat - centroidLat) * metersPerDegLat
		d := rssiToDistanceMeters(*s.RSSI)
		ranging = append(ranging, rangingPoint{x, y, d, 1 / (d * d)})
	}

	var est Estimate
	if len(ranging) >= minRangingSamples && rangingHasUsefulSpread(ranging, minRangingSpreadM) {
		if x, y, radius, wellExplained, ok := clipOutliers(ranging); ok {
			if !wellExplained {
				return Estimate{Method: MethodRejected}
			}
			est = Estimate{
				Lat:          centroidLat + y/metersPerDegLat,
				Lon:          centroidLon + x/metersPerDegLon,
				RadiusMeters: math.Max(radius, minRadiusMeters),
				Method:       "multilateration",
			}
		}
	}

	if est.Method == "" {
		// Fallback: centroid of receiver positions, with the RMS
		// distance from that centroid as the uncertainty radius (more
		// robust to outliers than a bounding-box diagonal).
		var sumSq float64
		for _, s := range samples {
			d := HaversineMeters(centroidLat, centroidLon, s.Lat, s.Lon)
			sumSq += d * d
		}
		radius := math.Max(math.Sqrt(sumSq/float64(n)), minRadiusMeters)
		est = Estimate{Lat: centroidLat, Lon: centroidLon, RadiusMeters: radius, Method: "centroid"}
	}

	if est.RadiusMeters > maxTrustworthyRadiusM {
		return Estimate{Method: MethodRejected}
	}
	return est
}

// dedupeByPosition collapses samples that share the same GPS fix
// (rounded to dedupePrecision) into one, averaging RSSI across the
// group when present. See the dedupePrecision comment for why this
// matters: without it, a burst of packets captured during one GPS dwell
// interval is counted as that many independent spatial observations.
func dedupeByPosition(samples []Sample) []Sample {
	type key struct{ lat, lon int64 }
	type group struct {
		lat, lon  float64
		rssiSum   int
		rssiCount int
		hasRSSI   bool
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
			g.hasRSSI = true
		}
	}

	out := make([]Sample, 0, len(order))
	for _, k := range order {
		g := groups[k]
		s := Sample{Lat: g.lat, Lon: g.lon}
		if g.hasRSSI {
			v := g.rssiSum / g.rssiCount
			s.RSSI = &v
		}
		out = append(out, s)
	}
	return out
}

func rssiToDistanceMeters(rssi int) float64 {
	exp := (refRSSIAt1m - float64(rssi)) / (10 * pathLossExponent)
	d := math.Pow(10, exp)
	switch {
	case d < 1:
		d = 1
	case d > 5000:
		d = 5000 // clamp an implausible extrapolation from the model
	}
	return d
}

func metersPerDegree(atLat float64) (perLat, perLon float64) {
	const metersPerDegLatConst = 111320.0
	perLat = metersPerDegLatConst
	perLon = metersPerDegLatConst * math.Cos(atLat*math.Pi/180)
	return perLat, perLon
}

type rangingPoint struct{ x, y, d, w float64 }

func rangingHasUsefulSpread(ranging []rangingPoint, minSpreadM float64) bool {
	minX, maxX := math.Inf(1), math.Inf(-1)
	minY, maxY := math.Inf(1), math.Inf(-1)
	for _, r := range ranging {
		minX, maxX = math.Min(minX, r.x), math.Max(maxX, r.x)
		minY, maxY = math.Min(minY, r.y), math.Max(maxY, r.y)
	}
	return (maxX-minX) > minSpreadM || (maxY-minY) > minSpreadM
}

// clipOutliers runs multilaterate, then iteratively excludes any point
// whose residual is more than sigmaClipK times the MAD-based spread of
// all residuals and re-fits, until nothing more is excluded, too few
// points remain to keep going, or maxClipIterations is reached. See the
// sigmaClipK doc comment for what this can and can't do. The returned
// wellExplained/radius come from whichever fit it settled on - the
// caller's existing rejection checks still run against that result, so
// clipping can only make a fit look better, never rubber-stamp a bad
// one.
func clipOutliers(points []rangingPoint) (x, y, radiusMeters float64, wellExplained, ok bool) {
	active := points
	for iter := 0; iter < maxClipIterations; iter++ {
		x, y, radiusMeters, wellExplained, ok = multilaterate(active)
		if !ok {
			return 0, 0, 0, false, false
		}

		// Deliberately unweighted, unlike the position/radius solve above:
		// validated against real data and reverted after it broke a
		// confirmed non-stationary BSSID. Weighting this by count let a
		// heavily-repeated-but-still-wrong cluster (e.g. the following
		// vehicle idling near the receiver at a stop) dominate what
		// counts as "normal," so clipping discarded the genuinely
		// contradictory points as outliers and converged on false
		// consistency. Every point gets an equal vote in what's an
		// outlier here, regardless of how many raw samples it represents.
		resid := residualsFor(active, x, y)
		spread := madSpread(resid)
		if spread < 1e-6 {
			break
		}

		kept := make([]rangingPoint, 0, len(active))
		for i, p := range active {
			if math.Abs(resid[i]) <= sigmaClipK*spread {
				kept = append(kept, p)
			}
		}
		if len(kept) == len(active) || len(kept) < minRangingSamples {
			break
		}
		active = kept
	}
	return x, y, radiusMeters, wellExplained, ok
}

func residualsFor(points []rangingPoint, x, y float64) []float64 {
	out := make([]float64, len(points))
	for i, p := range points {
		out[i] = math.Hypot(x-p.x, y-p.y) - p.d
	}
	return out
}

// madSpread returns the median absolute deviation of values, scaled by
// 1.4826 so it approximates a standard deviation for normally
// distributed data - MAD's usual advantage over a plain standard
// deviation is that one large outlier barely moves the median, so it
// doesn't inflate its own detection threshold the way a raw stdev would.
// Deliberately unweighted - see the comment where this is called.
func madSpread(values []float64) float64 {
	med := median(values)
	devs := make([]float64, len(values))
	for i, v := range values {
		devs[i] = math.Abs(v - med)
	}
	return median(devs) * 1.4826
}

func median(values []float64) float64 {
	sorted := append([]float64(nil), values...)
	sort.Float64s(sorted)
	n := len(sorted)
	if n == 0 {
		return 0
	}
	if n%2 == 1 {
		return sorted[n/2]
	}
	return (sorted[n/2-1] + sorted[n/2]) / 2
}

// multilaterate solves for the (x, y) position (meters, in a local
// tangent-plane around the sample centroid) that best fits the
// path-loss-derived distance constraints in points, via damped
// weighted Gauss-Newton (Levenberg-Marquardt) least squares. It returns
// ok=false if the normal equations are too close to singular to trust -
// not enough information either way. If ok=true, wellExplained reports
// whether the converged fit's own residuals are small enough, relative
// to what the RSSI itself implied, to trust as one fixed point; a
// false here is a positive finding (the data rules out a single fixed
// point), not just low confidence.
func multilaterate(points []rangingPoint) (x, y, radiusMeters float64, wellExplained, ok bool) {
	var wx, wy, wsum float64
	for _, p := range points {
		wx += p.w * p.x
		wy += p.w * p.y
		wsum += p.w
	}
	x, y = wx/wsum, wy/wsum

	for iter := 0; iter < maxGaussNewtonIters; iter++ {
		jtjA, jtjB, jtjC, jtrX, jtrY := normalEquations(points, x, y)
		A, C := jtjA+lmDamping, jtjC+lmDamping
		det := A*C - jtjB*jtjB
		if math.Abs(det) < 1e-9 {
			return 0, 0, 0, false, false
		}
		dx := (-jtrX*C + jtrY*jtjB) / det
		dy := (jtrX*jtjB - jtrY*A) / det
		x += dx
		y += dy
		if math.Hypot(dx, dy) < convergenceMeters {
			break
		}
	}
	if math.IsNaN(x) || math.IsNaN(y) {
		return 0, 0, 0, false, false
	}

	jtjA, jtjB, jtjC, _, _ := normalEquations(points, x, y)
	det := jtjA*jtjC - jtjB*jtjB
	radiusMeters = fallbackRadiusM
	if math.Abs(det) > 1e-9 {
		varX, varY := jtjC/det, jtjA/det
		if varX > 0 && varY > 0 {
			if r := math.Sqrt(varX + varY); !math.IsNaN(r) && r > 0 {
				radiusMeters = r
			}
		}
	}

	var sumAbsResid, sumImplied float64
	for _, p := range points {
		dist := math.Hypot(x-p.x, y-p.y)
		sumAbsResid += math.Abs(dist - p.d)
		sumImplied += p.d
	}
	n := float64(len(points))
	meanAbsResid, meanImplied := sumAbsResid/n, sumImplied/n
	wellExplained = !(meanAbsResid > rejectAbsResidualM && meanAbsResid > rejectResidualRatio*meanImplied)

	return x, y, radiusMeters, wellExplained, true
}

// normalEquations returns the weighted Gauss-Newton normal-equation terms
// for the current (x, y) estimate: the symmetric 2x2 J^T W J as
// (jtjA, jtjB; jtjB, jtjC), and J^T W r as (jtrX, jtrY).
func normalEquations(points []rangingPoint, x, y float64) (jtjA, jtjB, jtjC, jtrX, jtrY float64) {
	for _, p := range points {
		dx, dy := x-p.x, y-p.y
		dist := math.Hypot(dx, dy)
		if dist < 1e-6 {
			dist = 1e-6
		}
		resid := dist - p.d
		gx, gy := dx/dist, dy/dist
		jtjA += p.w * gx * gx
		jtjB += p.w * gx * gy
		jtjC += p.w * gy * gy
		jtrX += p.w * gx * resid
		jtrY += p.w * gy * resid
	}
	return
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
