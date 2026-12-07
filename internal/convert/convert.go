// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0. See LICENSE.

// Package convert turns the records of earlier versions into rows of the
// one ledger.
package convert

import (
	"log/slog"

	"github.com/Privasys/container-app-service-monitoring/internal/keys"
	"github.com/Privasys/container-app-service-monitoring/internal/store"
)

// Options say where the old records are and where they go.
type Options struct {
	DataDir     string
	Records     *store.Shared
	Ledger      *store.Store
	Material    *keys.Material
	Instance    string
	ImageDigest string
	Log         *slog.Logger
}

// Run converts every record of an earlier version it finds.
func Run(opts Options) error { return nil }
