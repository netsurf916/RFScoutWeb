package geo

import (
	"math"
	"math/rand"
	"testing"
)

const testLat, testLon = 38.98, -94.83

// at returns the lat/lon dx meters east and dy meters north of the test
// origin.
func at(dx, dy float64) (lat, lon float64) {
	perLat, perLon := metersPerDegree(testLat)
	return testLat + dy/perLat, testLon + dx/perLon
}

func sample(dx, dy float64, rssi int) Sample {
	lat, lon := at(dx, dy)
	return Sample{Lat: lat, Lon: lon, RSSI: &rssi}
}

// modelRSSI is what the path-loss prior predicts at distance d from a
// transmitter with power p0.
func modelRSSI(p0, d float64) int {
	return int(math.Round(p0 - 10*pathLossExponent*math.Log10(math.Max(d, 1))))
}

func distFrom(e Estimate, dx, dy float64) float64 {
	lat, lon := at(dx, dy)
	return HaversineMeters(e.Lat, e.Lon, lat, lon)
}

func TestEmpty(t *testing.T) {
	if e := EstimatePosition(nil); e != (Estimate{}) {
		t.Fatalf("got %+v", e)
	}
}

// The case that prompted the rework: three sightings along one street
// used to get a circle of about 150 m because the unscaled formal
// covariance of a collinear fit is huge. The drawn radius must now hug
// the sightings.
func TestCollinearFewSightingsHaveTightRadius(t *testing.T) {
	e := EstimatePosition([]Sample{sample(-20, 0, -78), sample(0, 0, -72), sample(20, 0, -76)})
	if e.Method == MethodRejected {
		t.Fatalf("rejected")
	}
	if e.RadiusMeters > 30 {
		t.Fatalf("radius %.1f m for sightings spanning 40 m", e.RadiusMeters)
	}
	for _, dx := range []float64{-20, 0, 20} {
		if d := distFrom(e, dx, 0); d > e.RadiusMeters+25 {
			t.Fatalf("sighting at %v is %.1f m from center, radius %.1f", dx, d, e.RadiusMeters)
		}
	}
	if e.UncertaintyMeters < minRadiusMeters {
		t.Fatalf("uncertainty %.1f below floor", e.UncertaintyMeters)
	}
}

func TestMultilaterationRecoversTransmitter(t *testing.T) {
	rng := rand.New(rand.NewSource(7))
	apX, apY, p0 := 35.0, -20.0, -44.0
	var s []Sample
	// Two perpendicular streets passing the AP, with shadowing noise.
	for d := -150.0; d <= 150; d += 10 {
		for _, xy := range [][2]float64{{d, 0}, {0, d}} {
			dist := math.Hypot(xy[0]-apX, xy[1]-apY)
			r := modelRSSI(p0, dist) + int(rng.NormFloat64()*4)
			if r > -93 {
				s = append(s, sample(xy[0], xy[1], r))
			}
		}
	}
	e := EstimatePosition(s)
	if e.Method != MethodMultilateration {
		t.Fatalf("method %q", e.Method)
	}
	if d := distFrom(e, apX, apY); d > 15 {
		t.Fatalf("center %.1f m from transmitter", d)
	}
	if e.UncertaintyMeters > 30 {
		t.Fatalf("uncertainty %.1f m for a well-constrained fit", e.UncertaintyMeters)
	}
	if e.RadiusMeters > 200 {
		t.Fatalf("radius %.1f m", e.RadiusMeters)
	}
}

// A strong signal everywhere across kilometers is something riding
// along with the receiver, not a fixed transmitter.
func TestFollowingDeviceRejected(t *testing.T) {
	var s []Sample
	for i := 0; i < 40; i++ {
		s = append(s, sample(float64(i)*100, float64(i%3)*20, -50-i%5))
	}
	if e := EstimatePosition(s); e.Method != MethodRejected {
		t.Fatalf("got %+v, want rejected", e)
	}
}

// Faint sightings far away must not inflate the circle of an AP that
// was also heard up close.
func TestFaintTailDoesNotInflateRadius(t *testing.T) {
	var s []Sample
	for d := -30.0; d <= 30; d += 5 {
		s = append(s, sample(d, 5, modelRSSI(-45, math.Hypot(d, 5))))
	}
	for d := 200.0; d <= 260; d += 20 {
		s = append(s, sample(d, 5, -92))
	}
	e := EstimatePosition(s)
	if e.Method == MethodRejected {
		t.Fatalf("rejected")
	}
	if e.RadiusMeters > 60 {
		t.Fatalf("radius %.1f m; faint tail dominated", e.RadiusMeters)
	}
}

func TestCentroidWithoutRSSI(t *testing.T) {
	var s []Sample
	for _, xy := range [][2]float64{{-10, 0}, {10, 0}, {0, -10}, {0, 10}} {
		lat, lon := at(xy[0], xy[1])
		s = append(s, Sample{Lat: lat, Lon: lon})
	}
	e := EstimatePosition(s)
	if e.Method != MethodCentroid {
		t.Fatalf("method %q", e.Method)
	}
	if d := distFrom(e, 0, 0); d > 0.5 {
		t.Fatalf("center %.2f m off", d)
	}
	if math.Abs(e.RadiusMeters-10) > 0.5 {
		t.Fatalf("radius %.2f, want ~10", e.RadiusMeters)
	}
}

func TestSingleSighting(t *testing.T) {
	e := EstimatePosition([]Sample{sample(0, 0, -80)})
	if e.Method != MethodWeightedCentroid {
		t.Fatalf("method %q", e.Method)
	}
	if e.RadiusMeters != minRadiusMeters {
		t.Fatalf("radius %.1f, want floor", e.RadiusMeters)
	}
	// -80 dBm under the prior is ~32 m away in an unknown direction.
	if want := rssiToDistanceMeters(-80, refRSSIAt1m); math.Abs(e.UncertaintyMeters-want) > 0.5 {
		t.Fatalf("uncertainty %.1f, want %.1f", e.UncertaintyMeters, want)
	}
}

func TestRepeatedFixCountsOnce(t *testing.T) {
	base := []Sample{sample(-20, 0, -78), sample(0, 0, -72), sample(20, 0, -76)}
	repeated := append([]Sample(nil), base...)
	for i := 0; i < 50; i++ {
		repeated = append(repeated, sample(20, 0, -76))
	}
	a, b := EstimatePosition(base), EstimatePosition(repeated)
	if HaversineMeters(a.Lat, a.Lon, b.Lat, b.Lon) > 0.01 || a.RadiusMeters != b.RadiusMeters {
		t.Fatalf("repeats changed the estimate: %+v vs %+v", a, b)
	}
}

// A LoRa node heard strongly at one place and faintly 3 km away is placed
// near the strong sighting and never rejected, unlike EstimatePosition.
func TestEstimateCentroidLongRange(t *testing.T) {
	if e := EstimateCentroid(nil); e != (Estimate{}) {
		t.Fatalf("empty: %+v", e)
	}
	samples := []Sample{sample(0, 0, -80), sample(50, 0, -82), sample(3000, 0, -120)}
	e := EstimateCentroid(samples)
	if e.Method != MethodWeightedCentroid {
		t.Fatalf("method %q", e.Method)
	}
	if d := distFrom(e, 25, 0); d > 100 {
		t.Fatalf("center %.0f m from the strong sightings", d)
	}
	if e.RadiusMeters < minRadiusMeters || e.RadiusMeters > 1000 {
		t.Fatalf("radius %.0f", e.RadiusMeters)
	}
	plain := EstimateCentroid([]Sample{{Lat: testLat, Lon: testLon}, {Lat: testLat + 0.01, Lon: testLon}})
	if plain.Method != MethodCentroid || math.Abs(plain.Lat-(testLat+0.005)) > 1e-9 {
		t.Fatalf("plain centroid: %+v", plain)
	}
}
