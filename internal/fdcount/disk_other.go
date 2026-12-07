// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0. See LICENSE.

//go:build !linux

package fdcount

import "errors"

// Disk is only measured on Linux, where the monitor runs.
func Disk(string) (used, total uint64, err error) {
	return 0, 0, errors.New("fdcount: disk usage is only measured on Linux")
}
