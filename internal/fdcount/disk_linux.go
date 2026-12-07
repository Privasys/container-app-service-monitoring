// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0. See LICENSE.

package fdcount

import "syscall"

// Disk returns the bytes used and the total size of the filesystem that
// holds path.
func Disk(path string) (used, total uint64, err error) {
	var st syscall.Statfs_t
	if err := syscall.Statfs(path, &st); err != nil {
		return 0, 0, err
	}
	bs := uint64(st.Bsize)
	total = st.Blocks * bs
	used = total - st.Bfree*bs
	return used, total, nil
}
