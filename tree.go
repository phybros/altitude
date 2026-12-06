package main

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"math"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Node is one outline item as the page sees it. Short JSON keys keep the
// payload small: p parent, r rank among siblings, t text, x done, c collapsed,
// h hours, e energy, n notes, col colour name, u last touched (ms).
type Node struct {
	ID  string  `json:"id"`
	P   *string `json:"p"`
	R   float64 `json:"r"`
	T   string  `json:"t"`
	X   bool    `json:"x"`
	C   bool    `json:"c"`
	Due string  `json:"due"`
	H   float64 `json:"h"`
	E   string  `json:"e"`
	N   string  `json:"n"`
	Col string  `json:"col"`
	U   int64   `json:"u"`
	Del bool    `json:"del,omitempty"`
	V   int64   `json:"v"`
}

const nodeColumns = `id, parent_id, pos, text, done, collapsed, due, hours, energy, notes, color, touched, deleted, version`

func scanNodes(rows *sql.Rows) ([]Node, error) {
	defer rows.Close()
	out := []Node{}
	for rows.Next() {
		var n Node
		var parent sql.NullString
		var done, collapsed, deleted int
		if err := rows.Scan(&n.ID, &parent, &n.R, &n.T, &done, &collapsed, &n.Due, &n.H, &n.E, &n.N, &n.Col, &n.U, &deleted, &n.V); err != nil {
			return nil, err
		}
		if parent.Valid {
			p := parent.String
			n.P = &p
		}
		n.X, n.C, n.Del = done != 0, collapsed != 0, deleted != 0
		out = append(out, n)
	}
	return out, rows.Err()
}

// ownerFor is whose tree a request reads and writes: always the signed-in
// user's. authMiddleware guarantees a user on every /api route; the panic only
// fires if a route were ever registered outside it, rather than falling back
// to some shared tree.
func ownerFor(r *http.Request) string {
	u := currentUser(r)
	if u == nil || u.ID == "" {
		panic("tree route reached without a signed-in user")
	}
	return u.ID
}

// ensureTree creates an owner's root item and version counter the first time
// they are needed.
func (app *App) ensureTree(ctx context.Context, owner string) error {
	if _, ok := app.ensured.Load(owner); ok {
		return nil
	}
	if _, err := app.db.ExecContext(ctx, `INSERT INTO tree_versions (owner_id, version) VALUES ($1, 0) ON CONFLICT (owner_id) DO NOTHING`, owner); err != nil {
		return err
	}
	if _, err := app.db.ExecContext(ctx, `INSERT INTO nodes (owner_id, id, parent_id, pos, text) VALUES ($1, 'r', NULL, 0, 'My tree') ON CONFLICT (owner_id, id) DO NOTHING`, owner); err != nil {
		return err
	}
	app.ensured.Store(owner, true)
	return nil
}

func (app *App) treeVersion(ctx context.Context, owner string) (int64, error) {
	if err := app.ensureTree(ctx, owner); err != nil {
		return 0, err
	}
	var v int64
	err := app.db.QueryRowContext(ctx, `SELECT version FROM tree_versions WHERE owner_id = $1`, owner).Scan(&v)
	return v, err
}

// GET /api/tree — every live item plus the version it reflects.
func (app *App) HandleTree(w http.ResponseWriter, r *http.Request) {
	// Read the version first: anything committed after it is re-sent by the
	// next /api/changes call, which is harmless.
	owner := ownerFor(r)
	v, err := app.treeVersion(r.Context(), owner)
	if err != nil {
		serverError(w, "read version", err)
		return
	}
	rows, err := app.db.QueryContext(r.Context(), `SELECT `+nodeColumns+` FROM nodes WHERE owner_id = $1 AND deleted = 0`, owner)
	if err != nil {
		serverError(w, "read tree", err)
		return
	}
	nodes, err := scanNodes(rows)
	if err != nil {
		serverError(w, "read tree", err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"version": v, "nodes": nodes})
}

// GET /api/changes?since=N — rows changed after version N, deletions included.
func (app *App) HandleChanges(w http.ResponseWriter, r *http.Request) {
	since, err := strconv.ParseInt(r.URL.Query().Get("since"), 10, 64)
	if err != nil || since < 0 {
		http.Error(w, "since must be a non-negative integer", http.StatusBadRequest)
		return
	}
	owner := ownerFor(r)
	v, err := app.treeVersion(r.Context(), owner)
	if err != nil {
		serverError(w, "read version", err)
		return
	}
	rows, err := app.db.QueryContext(r.Context(), `SELECT `+nodeColumns+` FROM nodes WHERE owner_id = $1 AND version > $2 ORDER BY version`, owner, since)
	if err != nil {
		serverError(w, "read changes", err)
		return
	}
	nodes, err := scanNodes(rows)
	if err != nil {
		serverError(w, "read changes", err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"version": v, "nodes": nodes})
}

type opRequest struct {
	Ops []struct {
		Op string                     `json:"op"`
		ID string                     `json:"id"`
		F  map[string]json.RawMessage `json:"f"`
	} `json:"ops"`
}

var (
	idPattern   = regexp.MustCompile(`^[A-Za-z0-9_-]{1,64}$`)
	datePattern = regexp.MustCompile(`^\d{4}-\d{2}-\d{2}$`)
	// The palette itself lives in the page; the server only checks the shape
	// of a name, so colours can be added without a server change.
	colorPattern = regexp.MustCompile(`^[a-z]{1,16}$`)
)

const (
	maxOpsPerRequest = 5000
	maxBodyBytes     = 8 << 20
	maxTextLen       = 20000
	maxNotesLen      = 100000
)

// fieldColumn maps the page's field names to columns and validates values.
func fieldColumn(id, key string, raw json.RawMessage) (string, any, error) {
	str := func(limit int) (string, error) {
		var s string
		if err := json.Unmarshal(raw, &s); err != nil {
			return "", fmt.Errorf("%s must be a string", key)
		}
		if len([]rune(s)) > limit {
			return "", fmt.Errorf("%s is too long", key)
		}
		return s, nil
	}
	num := func() (float64, error) {
		var f float64
		if err := json.Unmarshal(raw, &f); err != nil || math.IsNaN(f) || math.IsInf(f, 0) {
			return 0, fmt.Errorf("%s must be a number", key)
		}
		return f, nil
	}
	boolean := func() (int, error) {
		var b bool
		if err := json.Unmarshal(raw, &b); err != nil {
			return 0, fmt.Errorf("%s must be true or false", key)
		}
		if b {
			return 1, nil
		}
		return 0, nil
	}
	switch key {
	case "p":
		if id == "r" {
			return "", nil, errors.New("the root item cannot be moved")
		}
		var p *string
		if err := json.Unmarshal(raw, &p); err != nil || p == nil || !idPattern.MatchString(*p) || *p == id {
			return "", nil, errors.New("p must be another item's id")
		}
		return "parent_id", *p, nil
	case "r":
		f, err := num()
		return "pos", f, err
	case "t":
		s, err := str(maxTextLen)
		return "text", s, err
	case "x":
		b, err := boolean()
		return "done", b, err
	case "c":
		b, err := boolean()
		return "collapsed", b, err
	case "due":
		s, err := str(10)
		if err == nil && s != "" && !datePattern.MatchString(s) {
			err = errors.New("due must be YYYY-MM-DD")
		}
		return "due", s, err
	case "h":
		f, err := num()
		if err == nil && (f < 0 || f > 1e6) {
			err = errors.New("h is out of range")
		}
		return "hours", f, err
	case "e":
		s, err := str(10)
		if err == nil && s != "" && s != "low" && s != "med" && s != "high" {
			err = errors.New("e must be low, med or high")
		}
		return "energy", s, err
	case "n":
		s, err := str(maxNotesLen)
		return "notes", s, err
	case "col":
		s, err := str(16)
		if err == nil && s != "" && !colorPattern.MatchString(s) {
			err = errors.New("col must be a colour name")
		}
		return "color", s, err
	case "u":
		var u int64
		if err := json.Unmarshal(raw, &u); err != nil {
			return "", nil, errors.New("u must be an integer")
		}
		return "touched", u, nil
	default:
		return "", nil, fmt.Errorf("unknown field %q", key)
	}
}

// POST /api/ops — a batch of edits, applied in one transaction under one new
// tree version. "put" writes only the fields it names, so two devices editing
// different fields of the same item both keep their change. "del" leaves a
// tombstone; a delete wins over a later edit of the same item.
func (app *App) HandleOps(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, maxBodyBytes)
	var req opRequest
	dec := json.NewDecoder(r.Body)
	if err := dec.Decode(&req); err != nil {
		http.Error(w, "invalid JSON body", http.StatusBadRequest)
		return
	}
	owner := ownerFor(r)
	if len(req.Ops) == 0 {
		v, err := app.treeVersion(r.Context(), owner)
		if err != nil {
			serverError(w, "read version", err)
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"version": v})
		return
	}
	if len(req.Ops) > maxOpsPerRequest {
		http.Error(w, "too many ops in one request", http.StatusRequestEntityTooLarge)
		return
	}

	type prepared struct {
		del  bool
		id   string
		cols []string
		vals []any
	}
	plan := make([]prepared, 0, len(req.Ops))
	for i, op := range req.Ops {
		if !idPattern.MatchString(op.ID) {
			http.Error(w, fmt.Sprintf("op %d: invalid id", i), http.StatusBadRequest)
			return
		}
		switch op.Op {
		case "del":
			if op.ID == "r" {
				http.Error(w, "the root item cannot be deleted", http.StatusBadRequest)
				return
			}
			plan = append(plan, prepared{del: true, id: op.ID})
		case "put":
			p := prepared{id: op.ID}
			for key, raw := range op.F {
				col, val, err := fieldColumn(op.ID, key, raw)
				if err != nil {
					http.Error(w, fmt.Sprintf("op %d: %v", i, err), http.StatusBadRequest)
					return
				}
				if col == "" {
					continue
				}
				p.cols = append(p.cols, col)
				p.vals = append(p.vals, val)
			}
			plan = append(plan, p)
		default:
			http.Error(w, fmt.Sprintf("op %d: op must be put or del", i), http.StatusBadRequest)
			return
		}
	}

	var updatedBy any
	if u := currentUser(r); u != nil {
		updatedBy = u.ID
	}

	ctx := r.Context()
	if err := app.ensureTree(ctx, owner); err != nil {
		serverError(w, "ensure tree", err)
		return
	}
	tx, err := app.db.BeginTx(ctx, nil)
	if err != nil {
		serverError(w, "begin", err)
		return
	}
	defer tx.Rollback()

	// Bumping the owner's counter row also serialises that owner's writers on
	// PostgreSQL, so versions are handed out in commit order.
	var version int64
	if err := tx.QueryRowContext(ctx, `UPDATE tree_versions SET version = version + 1 WHERE owner_id = $1 RETURNING version`, owner).Scan(&version); err != nil {
		serverError(w, "bump version", err)
		return
	}
	for _, p := range plan {
		if p.del {
			if _, err := tx.ExecContext(ctx, `UPDATE nodes SET deleted = 1, version = $1, updated_by = $2 WHERE owner_id = $3 AND id = $4`, version, updatedBy, owner, p.id); err != nil {
				serverError(w, "delete", err)
				return
			}
			continue
		}
		cols := append([]string{"owner_id", "id"}, p.cols...)
		cols = append(cols, "version", "updated_by")
		args := append([]any{owner, p.id}, p.vals...)
		args = append(args, version, updatedBy)
		ph := make([]string, len(cols))
		sets := make([]string, 0, len(cols))
		for i, c := range cols {
			ph[i] = "$" + strconv.Itoa(i+1)
			if c != "id" && c != "owner_id" {
				sets = append(sets, c+" = excluded."+c)
			}
		}
		q := `INSERT INTO nodes (` + strings.Join(cols, ", ") + `) VALUES (` + strings.Join(ph, ", ") + `)
			ON CONFLICT (owner_id, id) DO UPDATE SET ` + strings.Join(sets, ", ") + ` WHERE nodes.deleted = 0`
		if _, err := tx.ExecContext(ctx, q, args...); err != nil {
			serverError(w, "upsert", err)
			return
		}
	}
	if err := tx.Commit(); err != nil {
		serverError(w, "commit", err)
		return
	}
	app.broker.Publish(owner, version)
	writeJSON(w, http.StatusOK, map[string]any{"version": version})
}

// GET /api/events — Server-Sent Events. Sends the current tree version on
// connect and every time it changes; the page then pulls /api/changes.
func (app *App) HandleEvents(w http.ResponseWriter, r *http.Request) {
	rc := http.NewResponseController(w)
	_ = rc.SetWriteDeadline(time.Time{})
	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Accel-Buffering", "no")

	owner := ownerFor(r)
	ch := app.broker.Subscribe(owner)
	defer app.broker.Unsubscribe(ch)

	v, err := app.treeVersion(r.Context(), owner)
	if err != nil {
		serverError(w, "read version", err)
		return
	}
	fmt.Fprintf(w, "retry: 3000\nevent: v\ndata: %d\n\n", v)
	if err := rc.Flush(); err != nil {
		return
	}
	ping := time.NewTicker(25 * time.Second)
	defer ping.Stop()
	for {
		select {
		case <-r.Context().Done():
			return
		case <-app.broker.done:
			return
		case v := <-ch:
			fmt.Fprintf(w, "event: v\ndata: %d\n\n", v)
		case <-ping.C:
			fmt.Fprint(w, ": ping\n\n")
		}
		if err := rc.Flush(); err != nil {
			return
		}
	}
}

// Broker fans tree-version notifications out to the open event streams of the
// tree's owner only. Each subscriber keeps only the newest version, so a slow
// client never blocks.
type Broker struct {
	mu   sync.Mutex
	subs map[chan int64]string
	done chan struct{}
	once sync.Once
}

func newBroker() *Broker {
	return &Broker{subs: map[chan int64]string{}, done: make(chan struct{})}
}

func (b *Broker) Subscribe(owner string) chan int64 {
	ch := make(chan int64, 1)
	b.mu.Lock()
	b.subs[ch] = owner
	b.mu.Unlock()
	return ch
}

func (b *Broker) Unsubscribe(ch chan int64) {
	b.mu.Lock()
	delete(b.subs, ch)
	b.mu.Unlock()
}

func (b *Broker) Publish(owner string, v int64) {
	b.mu.Lock()
	defer b.mu.Unlock()
	for ch, o := range b.subs {
		if o != owner {
			continue
		}
		select {
		case <-ch:
		default:
		}
		ch <- v
	}
}

func (b *Broker) Close() { b.once.Do(func() { close(b.done) }) }

func serverError(w http.ResponseWriter, what string, err error) {
	log.Printf("%s: %v", what, err)
	http.Error(w, "internal error", http.StatusInternalServerError)
}
