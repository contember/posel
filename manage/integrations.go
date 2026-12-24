package manage

import (
	"context"
	"maps"
	"sync"
	"time"

	"github.com/contember/posel/core"
	"github.com/contember/posel/state"
)

// overview is the state of all integrations for a page that people look at.
type overview struct {
	AsOf time.Time `json:"asOf"`
	// Revision is the one that runs at the instance that answers.
	Revision     int           `json:"revision"`
	Instances    []living      `json:"instances"`
	Integrations []integration `json:"integrations"`
}

type living struct {
	Binary   string    `json:"binary"`
	Revision int       `json:"revision"`
	Seen     time.Time `json:"seen"`
}

const (
	open            = "open"
	partlySuspended = "partly-suspended"
	suspendedWhole  = "suspended"
)

type integration struct {
	Upstream string `json:"upstream"`
	Origin   string `json:"origin"`
	// State is `suspended` when no grant lets a call through, `partly-suspended` when only some do.
	State       string `json:"state"`
	Suspensions []stop `json:"suspensions"`
	Credentials string `json:"credentials"`
	// CredentialExpires stays null: no module has a credential that states its end.
	CredentialExpires *time.Time    `json:"credentialExpires"`
	Calls             calls         `json:"calls"`
	Grants            []grantStatus `json:"grants"`
}

// stop is a suspension without the names and shapes it has collected.
type stop struct {
	ID      string     `json:"id"`
	Kind    string     `json:"kind"`
	Target  string     `json:"target"`
	Reason  string     `json:"reason"`
	By      string     `json:"by"`
	At      time.Time  `json:"at"`
	Expires *time.Time `json:"expires"`
	// Stated is null when a person made the suspension.
	Stated *core.Stated `json:"stated"`
}

type calls struct {
	Since time.Time `json:"since"`
	core.Traffic
}

type grantStatus struct {
	Name      string       `json:"name"`
	Principal string       `json:"principal"`
	Method    string       `json:"method"`
	Path      string       `json:"path"`
	Suspended bool         `json:"suspended"`
	Daily     *dailyStatus `json:"daily"`
}

type dailyStatus struct {
	Day    string  `json:"day"`
	Max    int64   `json:"max"`
	Totals []total `json:"totals"`
	// Unknown is how many of the day's calls may or may not have been carried out. Somebody has to look at the vendor.
	Unknown int `json:"unknown"`
	// Previous is about the day before, whose calls still wait for that look after midnight.
	Previous previousDay `json:"previous"`
}

type previousDay struct {
	Day     string `json:"day"`
	Unknown int    `json:"unknown"`
}

type total struct {
	By    map[string]string `json:"by"`
	Taken int64             `json:"taken"`
}

func (c *Controller) report() state.Report {
	revision, _ := c.app.Active()
	since, traffic := c.app.Traffic()
	return state.Report{Binary: core.Binary(), Revision: revision, Seen: time.Now().UTC(), Since: since, Calls: traffic}
}

func (c *Controller) integrations(ctx context.Context) (*overview, error) {
	stops, _, err := c.store.Suspensions(ctx)
	if err != nil {
		return nil, err
	}
	reports, err := c.store.Others(ctx)
	if err != nil {
		return nil, err
	}
	reports = append([]state.Report{c.report()}, reports...)
	now := time.Now().UTC()
	revision, spec, credentials := c.app.Credentials(ctx)
	out := &overview{AsOf: now, Revision: revision, Instances: []living{}, Integrations: []integration{}}
	for _, r := range reports {
		out.Instances = append(out.Instances, living{r.Binary, r.Revision, r.Seen})
	}
	if spec == nil {
		return out, nil
	}
	// One request reads a day once, however long that takes, and all its grants show the same reading.
	read := map[string]*state.Limits{}
	day := func(day string) (_ *state.Limits, err error) {
		if read[day] == nil {
			read[day], err = c.days.read(ctx, c.store, day)
		}
		return read[day], err
	}
	for _, name := range core.SortedKeys(spec.Upstreams) {
		i := integration{
			Upstream: name, Origin: spec.Upstreams[name].Origin, State: open, Suspensions: []stop{}, Credentials: credentials[name],
			Calls: callsOf(spec.Upstreams[name].Origin, reports), Grants: []grantStatus{},
		}
		passing := 0
		listed, whole := map[string]bool{}, false
		list := func(x core.Suspension) {
			if !listed[x.ID] {
				listed[x.ID] = true
				i.Suspensions = append(i.Suspensions, stop{x.ID, x.Kind, x.Target, x.Reason, x.By, x.At, x.Expires, x.Stated})
			}
		}
		for _, x := range stops {
			if x.StopsUpstream(spec, name) {
				whole = true
				list(x)
			}
		}
		for _, grant := range core.SortedKeys(spec.Grants) {
			g := spec.Grants[grant]
			if g.Upstream != name {
				continue
			}
			s := grantStatus{Name: grant, Principal: g.Principal, Method: g.Method, Path: g.Path}
			for _, x := range stops {
				if x.Stops(spec, grant) {
					s.Suspended = true
					list(x)
				}
			}
			if !s.Suspended {
				passing++
			}
			if g.Daily != nil {
				if s.Daily, err = daily(spec, grant, now, day); err != nil {
					return nil, err
				}
			}
			i.Grants = append(i.Grants, s)
		}
		switch {
		case whole, passing == 0 && len(i.Grants) > 0:
			i.State = suspendedWhole
		case passing < len(i.Grants):
			i.State = partlySuspended
		}
		out.Integrations = append(out.Integrations, i)
	}
	return out, nil
}

// callsOf joins what the living instances have counted. All of them have counted since the time it gives; some of the calls
// may be older.
func callsOf(origin string, reports []state.Report) calls {
	out := calls{Since: reports[0].Since}
	for _, r := range reports {
		if r.Since.After(out.Since) {
			out.Since = r.Since
		}
		out.Traffic = out.Traffic.Add(r.Calls[origin])
	}
	return out
}

func daily(spec *core.Spec, grant string, now time.Time, read func(day string) (*state.Limits, error)) (*dailyStatus, error) {
	day := spec.Grants[grant].Daily.Day(now)
	date, err := time.Parse(time.DateOnly, day)
	if err != nil {
		return nil, err
	}
	before := date.AddDate(0, 0, -1).Format(time.DateOnly)
	today, err := read(day)
	if err != nil {
		return nil, err
	}
	yesterday, err := read(before)
	if err != nil {
		return nil, err
	}
	out := dailyOf(spec, grant, day, today, now)
	out.Previous = previousDay{before, dailyOf(spec, grant, before, yesterday, now).Unknown}
	return out, nil
}

// longestReading bounds one. It goes on when the one who asked first leaves, so the others need not start anew.
const longestReading = 30 * time.Second

// days joins the requests that need the same day. A reading takes as many reads as the day has operations, from the
// table that the calls need too.
type days struct {
	// shared is how long one reading of a day serves all who ask.
	shared time.Duration

	mu    sync.Mutex
	known map[string]reading
}

type reading struct {
	at     time.Time
	limits *state.Limits
	err    error
}

func (d *days) read(ctx context.Context, store state.Store, day string) (*state.Limits, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	maps.DeleteFunc(d.known, func(_ string, r reading) bool { return time.Since(r.at) >= d.shared })
	r, ok := d.known[day]
	if !ok {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), longestReading)
		defer cancel()
		r.limits, r.err = store.Limits(ctx, day)
		r.at = time.Now()
		if d.known == nil {
			d.known = map[string]reading{}
		}
		d.known[day] = r
	}
	return r.limits, r.err
}

// dailyOf finds the totals that the grant's limit bounds. There is one for each values of `by` that the day has seen.
func dailyOf(spec *core.Spec, grant, day string, limits *state.Limits, now time.Time) *dailyStatus {
	out := &dailyStatus{Day: day, Max: spec.Grants[grant].Daily.Max, Totals: []total{}}
	seen := map[string]bool{}
	for _, r := range limits.Reservations {
		by, ok := spec.TakesFrom(&r.Reservation, grant)
		if !ok {
			continue
		}
		if !seen[r.Counter] {
			seen[r.Counter] = true
			out.Totals = append(out.Totals, total{by, limits.Totals[r.Counter]})
		}
		if unresolved(r, now) {
			out.Unknown++
		}
	}
	return out
}

// unresolved also holds for a call whose process died before it wrote down how the call ended.
func unresolved(r state.Reservation, now time.Time) bool {
	return r.Held && (r.Outcome == core.Unknown || r.Outcome == "" && now.After(r.Until))
}
