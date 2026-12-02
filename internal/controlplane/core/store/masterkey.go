package store

import (
	"context"
	"encoding/json"
	"fmt"

	"github.com/jackc/pgx/v5"
)

// MasterKeyKey is the settings row that records that this installation has
// a PKCS#11 master key (ADR-0025). Its value is the label of the key the
// control plane first started with.
const MasterKeyKey = "pkcs11_master_key"

// MasterKeyMarked reports whether the master key marker exists. Before
// WS1's migrations have run there is no settings table and no marker.
func MasterKeyMarked(ctx context.Context, conn *pgx.Conn) (bool, error) {
	var migrated bool
	if err := conn.QueryRow(ctx, `SELECT to_regclass('settings') IS NOT NULL`).Scan(&migrated); err != nil || !migrated {
		return false, err
	}
	var marked bool
	err := conn.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM settings WHERE key = $1)`, MasterKeyKey).Scan(&marked)
	return marked, err
}

// MarkMasterKey records the master key marker; an existing marker is kept.
func MarkMasterKey(ctx context.Context, q Querier, label string) error {
	v, err := json.Marshal(label)
	if err != nil {
		return err
	}
	if _, err := q.Exec(ctx, `INSERT INTO settings (key, value) VALUES ($1, $2::jsonb) ON CONFLICT (key) DO NOTHING`, MasterKeyKey, string(v)); err != nil {
		return fmt.Errorf("store: mark master key: %w", err)
	}
	return nil
}
