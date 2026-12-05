package db

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"time"
)

// engineFeedLock serializes inserts into engine_feed so ids commit in order: a
// reader that has seen id n never later meets a smaller id.
const engineFeedLock = 7337741020

// EngineEvent is one row of the engine API's change feed (docs/engine-api.md §7).
type EngineEvent struct {
	ID      string          `json:"id"`
	Type    string          `json:"type"`
	Version int             `json:"version"`
	SiteID  string          `json:"siteId,omitempty"`
	OrderID string          `json:"orderId,omitempty"`
	OrgID   string          `json:"orgId,omitempty"`
	At      time.Time       `json:"at"`
	Data    json.RawMessage `json:"data"`
}

// EngineIDs names what an event is about. engine.* events carry none.
type EngineIDs struct{ SiteID, OrderID, OrgID string }

// EmitEngineEvent appends an event inside tx. Call it last in the transaction:
// the feed lock is held until the commit.
func EmitEngineEvent(tx *sql.Tx, typ string, ids EngineIDs, data any) error {
	raw, err := json.Marshal(data)
	if err != nil {
		return err
	}
	if _, err := tx.Exec(`SELECT pg_advisory_xact_lock($1)`, engineFeedLock); err != nil {
		return err
	}
	_, err = tx.Exec(`INSERT INTO engine_feed(type, site_id, order_id, org_id, data)
VALUES ($1, NULLIF($2,'')::uuid, NULLIF($3,'')::uuid, NULLIF($4,'')::uuid, $5)`,
		typ, ids.SiteID, ids.OrderID, ids.OrgID, raw)
	return err
}

// EngineEvents returns at most limit events after the cursor (all when cursor
// is empty), oldest first, and whether more follow.
func (d *DB) EngineEvents(cursor string, limit int) ([]EngineEvent, bool, error) {
	after := int64(0)
	if cursor != "" {
		n, err := strconv.ParseInt(cursor, 10, 64)
		if err != nil || n < 0 {
			return nil, false, fmt.Errorf("bad cursor")
		}
		after = n
	}
	rows, err := d.Query(`SELECT id, type, version, COALESCE(site_id::text,''), COALESCE(order_id::text,''), COALESCE(org_id::text,''), at, data
FROM engine_feed WHERE id > $1 ORDER BY id LIMIT $2`, after, limit+1)
	if err != nil {
		return nil, false, err
	}
	defer rows.Close()
	out := []EngineEvent{}
	for rows.Next() {
		var e EngineEvent
		var id int64
		if err := rows.Scan(&id, &e.Type, &e.Version, &e.SiteID, &e.OrderID, &e.OrgID, &e.At, &e.Data); err != nil {
			return nil, false, err
		}
		e.ID, e.At = strconv.FormatInt(id, 10), e.At.UTC()
		out = append(out, e)
	}
	if err := rows.Err(); err != nil {
		return nil, false, err
	}
	more := len(out) > limit
	if more {
		out = out[:limit]
	}
	return out, more, nil
}

// EngineEvidence returns a stored evidence file; ok is false when it does not
// exist or its retention ended.
func (d *DB) EngineEvidence(id string) (contentType string, body []byte, ok bool, err error) {
	n, perr := strconv.ParseInt(id, 10, 64)
	if perr != nil || n <= 0 {
		return "", nil, false, nil
	}
	err = d.QueryRow(`SELECT content_type, body FROM engine_evidence WHERE id=$1 AND (delete_after IS NULL OR delete_after > now())`, n).
		Scan(&contentType, &body)
	if errors.Is(err, sql.ErrNoRows) {
		return "", nil, false, nil
	}
	return contentType, body, err == nil, err
}

// LLMTokensSince sums the input and output tokens of every model call since t:
// the engine's spend against its monthly ceiling.
func (d *DB) LLMTokensSince(t time.Time) (int64, error) {
	var n int64
	err := d.QueryRow(`SELECT COALESCE(SUM(input_tokens + output_tokens),0) FROM llm_usage WHERE ts >= $1`, t).Scan(&n)
	return n, err
}
