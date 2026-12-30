package stats

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"
)

// Selector applies identical dimensions to client events and rollups.
// Network is public, none, or private:<network name>.
type Selector struct {
	Domain, Network, Route, Cache string
	Failures                      bool
}

func (s Selector) Where() (string, []any, error) {
	clauses := []string{"kind='client'"}
	var args []any
	if s.Domain != "" {
		name, err := CanonicalHost(s.Domain)
		if err != nil {
			return "", nil, err
		}
		if name == "" && s.Domain != "." {
			return "", nil, errors.New("invalid domain")
		}
		clauses = append(clauses, "name=?")
		args = append(args, name)
	}
	if s.Network != "" {
		switch {
		case s.Network == "public":
			clauses = append(clauses, "public=1")
		case s.Network == "none":
			clauses = append(clauses, "public=0 AND network=''")
		case strings.HasPrefix(s.Network, "private:") && len(s.Network) > len("private:"):
			clauses = append(clauses, "public=0 AND network=?")
			args = append(args, strings.TrimPrefix(s.Network, "private:"))
		default:
			return "", nil, errors.New("network must be public, none, or private:<name>")
		}
	}
	if s.Route != "" {
		clauses = append(clauses, "route=?")
		args = append(args, s.Route)
	}
	if s.Cache != "" {
		switch s.Cache {
		case "hit", "miss", "joined":
		default:
			return "", nil, errors.New("cache must be hit, miss, or joined")
		}
		clauses = append(clauses, "cache=?")
		args = append(args, s.Cache)
	}
	if s.Failures {
		clauses = append(clauses, "(delivery_failed=1 OR (rcode<>0 AND rcode<>3))")
	}
	return strings.Join(clauses, " AND "), args, nil
}

type Event struct {
	ID             int64     `json:"id"`
	Timestamp      time.Time `json:"timestamp_utc"`
	Name           string    `json:"name"`
	Type           uint16    `json:"type"`
	Transport      string    `json:"transport"`
	Route          string    `json:"route"`
	Network        string    `json:"network"`
	Public         bool      `json:"public"`
	Cache          string    `json:"cache"`
	Result         string    `json:"result"`
	Rcode          int       `json:"rcode"`
	ElapsedNS      int64     `json:"elapsed_ns"`
	DeliveryFailed bool      `json:"delivery_failed"`
}
type CoverageInterval struct {
	Start time.Time `json:"start_utc"`
	End   time.Time `json:"end_utc"`
	Clean bool      `json:"clean"`
}
type HistoryHealth struct {
	State           string     `json:"state"`
	DroppedClients  *uint64    `json:"dropped_clients"`
	DroppedAttempts *uint64    `json:"dropped_attempts"`
	Malformed       *uint64    `json:"malformed"`
	LossStart       *time.Time `json:"loss_start_utc"`
	LossEnd         *time.Time `json:"loss_end_utc"`
	UnknownGap      bool       `json:"unknown_gap"`
	UnknownSince    *time.Time `json:"unknown_since_utc"`
	UnknownThrough  *time.Time `json:"unknown_through_utc"`
}

type History struct {
	Health         HistoryHealth      `json:"health"`
	SchemaVersion  int                `json:"schema_version"`
	RequestedSince time.Time          `json:"requested_since_utc"`
	AvailableSince time.Time          `json:"available_since_utc"`
	Until          time.Time          `json:"until_utc"`
	Truncated      bool               `json:"truncated"`
	Precision      string             `json:"precision"`
	Coverage       []CoverageInterval `json:"coverage"`
	Events         []Event            `json:"events"`
}

func ReadHistory(ctx context.Context, path string, now time.Time, since time.Duration, limit int, selector Selector) (History, error) {
	h := History{SchemaVersion: 1, Events: []Event{}, Coverage: []CoverageInterval{}, Precision: "event"}
	if since <= 0 || limit <= 0 {
		return h, errors.New("since and limit must be positive")
	}
	where, args, err := selector.Where()
	if err != nil {
		return h, err
	}
	var generation uint64
	err = ReadSnapshot(ctx, path, now, func(ctx context.Context, s Snapshot) error {
		generation = s.Generation
		h.Until = s.Now
		h.RequestedSince = s.Now.Add(-since)
		h.AvailableSince = h.RequestedSince
		if h.AvailableSince.Before(s.EventCutoff) {
			h.AvailableSince = s.EventCutoff
		}
		if h.AvailableSince.Before(s.GenerationStart) {
			h.AvailableSince = s.GenerationStart
		}
		h.Truncated = h.AvailableSince.After(h.RequestedSince)
		rows, err := s.Tx.QueryContext(ctx, `SELECT start_ns,end_ns,clean FROM coverage WHERE end_ns>=? AND start_ns<=? ORDER BY start_ns,id`, h.AvailableSince.UnixNano(), s.Now.UnixNano())
		if err != nil {
			return err
		}
		for rows.Next() {
			var a, b int64
			var clean bool
			if err = rows.Scan(&a, &b, &clean); err != nil {
				rows.Close()
				return err
			}
			h.Coverage = append(h.Coverage, CoverageInterval{time.Unix(0, max(a, h.AvailableSince.UnixNano())).UTC(), time.Unix(0, min(b, s.Now.UnixNano())).UTC(), clean})
		}
		if err = rows.Err(); err != nil {
			rows.Close()
			return err
		}
		rows.Close()
		params := append([]any{h.AvailableSince.UnixNano(), s.Now.UnixNano()}, args...)
		params = append(params, limit)
		rows, err = s.Tx.QueryContext(ctx, fmt.Sprintf(`SELECT id,ts_ns,name,qtype,transport,route,network,public,cache,result,rcode,elapsed_ns,delivery_failed FROM events WHERE ts_ns>=? AND ts_ns<=? AND %s ORDER BY ts_ns DESC,id DESC LIMIT ?`, where), params...)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var e Event
			var ts int64
			if err = rows.Scan(&e.ID, &ts, &e.Name, &e.Type, &e.Transport, &e.Route, &e.Network, &e.Public, &e.Cache, &e.Result, &e.Rcode, &e.ElapsedNS, &e.DeliveryFailed); err != nil {
				return err
			}
			e.Timestamp = time.Unix(0, ts).UTC()
			h.Events = append(h.Events, e)
		}
		return rows.Err()
	})
	if err != nil {
		return h, err
	}
	status, err := ReadStatus(ctx, path, now)
	if err != nil {
		return h, err
	}
	if status.Generation != generation {
		h.Health = HistoryHealth{State: "unknown", UnknownGap: true}
	} else {
		h.Health = HistoryHealth{State: status.State, DroppedClients: status.KnownDroppedClients, DroppedAttempts: status.KnownDroppedAttempts, Malformed: status.KnownMalformed, LossStart: status.LossStart, LossEnd: status.LossEnd, UnknownGap: status.UnknownGap, UnknownSince: status.UnknownSince, UnknownThrough: status.UnknownThrough}
	}
	return h, nil
}

// MarshalJSON preserves unavailable labels as null without losing public identity.
func (e Event) MarshalJSON() ([]byte, error) {
	type event Event
	var route, network, cache *string
	if e.Route != "" {
		route = &e.Route
	}
	if e.Public || e.Network != "" {
		network = &e.Network
	}
	if e.Cache != "" {
		cache = &e.Cache
	}
	return json.Marshal(struct {
		event
		Route   *string `json:"route"`
		Network *string `json:"network"`
		Cache   *string `json:"cache"`
	}{event(e), route, network, cache})
}

// CanonicalHost converts DNS presentation escapes to the stored wire name.
func CanonicalHost(input string) (string, error) {
	var b strings.Builder
	for i := 0; i < len(input); i++ {
		c := input[i]
		if c == '.' && i == len(input)-1 {
			break
		}
		if c == '\\' {
			i++
			if i == len(input) {
				return "", errors.New("invalid dangling domain escape")
			}
			c = input[i]
			if i+2 < len(input) && input[i] >= '0' && input[i] <= '9' && input[i+1] >= '0' && input[i+1] <= '9' && input[i+2] >= '0' && input[i+2] <= '9' {
				n := int(input[i]-'0')*100 + int(input[i+1]-'0')*10 + int(input[i+2]-'0')
				if n > 255 {
					return "", errors.New("invalid domain escape")
				}
				c = byte(n)
				i += 2
			}
		}
		b.WriteByte(c)
	}
	return strings.ToLower(b.String()), nil
}
