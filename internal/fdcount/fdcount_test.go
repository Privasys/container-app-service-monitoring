// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0. See LICENSE.

package fdcount

import (
	"strings"
	"testing"
)

const sample = `  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode
   0: 00000000:1F90 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 100 1 0000000000000000 100 0 0 10 0
   1: 0100007F:1F90 0200007F:C350 01 00000000:00000000 00:00000000 00000000     0        0 101 1 0000000000000000 20 4 30 10 -1
   2: 0A00000A:D431 51B39B22:01BB 08 00000000:00000000 00:00000000 00000000     0        0 102 1 0000000000000000 20 4 30 10 -1
`

func TestTheTCPTableIsRead(t *testing.T) {
	got, err := parseTCP(strings.NewReader(sample))
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 3 {
		t.Fatalf("rows: %d", len(got))
	}
	if got[0].state != "LISTEN" || got[0].localPort != "8080" || got[0].inode != "100" {
		t.Fatalf("listener: %+v", got[0])
	}
	if got[1].remote != "127.0.0.2:50000" || got[1].state != "ESTABLISHED" {
		t.Fatalf("incoming: %+v", got[1])
	}
	if got[2].remote != "34.155.179.81:443" || got[2].state != "CLOSE_WAIT" {
		t.Fatalf("outgoing: %+v", got[2])
	}
}

func TestTopIsLargestFirst(t *testing.T) {
	c := Census{Groups: map[string]int{"a": 1, "b": 5, "c": 3}}
	if got := strings.Join(c.Top(2), ","); got != "b=5,c=3" {
		t.Fatal(got)
	}
}
