// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0. See LICENSE.

package core

// CheckpointKey and ContinuityKey are where a checkpoint and the continuity
// ending at it are kept, for the tests that damage them.
func CheckpointKey(version uint64) []byte { return checkpointKey(version) }

func ContinuityKey(version uint64) []byte { return continuityKey(version) }
