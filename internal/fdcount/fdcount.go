// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0. See LICENSE.

// Package fdcount counts the process's open file descriptors by kind, so a
// leak shows in the logs long before the process runs out: which sockets
// (to whom, in which state) and how many files.
package fdcount

import (
	"bufio"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
)

// Census is one count of the open descriptors.
type Census struct {
	Total   int
	Files   int
	Sockets int
	Other   int
	// Groups counts TCP sockets by where they lead: "in:<state>" for a
	// connection to one of the process's listening ports, otherwise
	// "<remote ip:port> <state>".
	Groups map[string]int
	// Limit is the soft limit on open files, 0 when unknown.
	Limit int
}

// Top returns the n largest groups, largest first, as "group=count".
func (c Census) Top(n int) []string {
	type kv struct {
		k string
		v int
	}
	all := make([]kv, 0, len(c.Groups))
	for k, v := range c.Groups {
		all = append(all, kv{k, v})
	}
	sort.Slice(all, func(i, j int) bool {
		if all[i].v != all[j].v {
			return all[i].v > all[j].v
		}
		return all[i].k < all[j].k
	})
	out := []string{}
	for i := 0; i < len(all) && i < n; i++ {
		out = append(out, fmt.Sprintf("%s=%d", all[i].k, all[i].v))
	}
	return out
}

// Take counts the descriptors of this process. It needs /proc.
func Take() (Census, error) {
	return take("/proc/self")
}

func take(proc string) (Census, error) {
	c := Census{Groups: map[string]int{}}
	entries, err := os.ReadDir(filepath.Join(proc, "fd"))
	if err != nil {
		return c, err
	}
	sockets := map[string]bool{}
	for _, e := range entries {
		target, err := os.Readlink(filepath.Join(proc, "fd", e.Name()))
		if err != nil {
			continue // closed while reading
		}
		c.Total++
		switch {
		case strings.HasPrefix(target, "socket:["):
			c.Sockets++
			sockets[strings.TrimSuffix(strings.TrimPrefix(target, "socket:["), "]")] = true
		case strings.HasPrefix(target, "/"):
			c.Files++
		default:
			c.Other++
		}
	}
	var conns []conn
	for _, name := range []string{"tcp", "tcp6"} {
		f, err := os.Open(filepath.Join(proc, "net", name))
		if err != nil {
			continue
		}
		got, _ := parseTCP(f)
		f.Close()
		conns = append(conns, got...)
	}
	listening := map[string]bool{}
	for _, k := range conns {
		if sockets[k.inode] && k.state == "LISTEN" {
			listening[k.localPort] = true
		}
	}
	for _, k := range conns {
		if !sockets[k.inode] || k.state == "LISTEN" {
			continue
		}
		if listening[k.localPort] {
			c.Groups["in:"+k.state]++
		} else {
			c.Groups[k.remote+" "+k.state]++
		}
	}
	c.Limit = limit(proc)
	return c, nil
}

type conn struct {
	localPort, remote, state, inode string
}

var tcpStates = map[string]string{
	"01": "ESTABLISHED", "02": "SYN_SENT", "03": "SYN_RECV", "04": "FIN_WAIT1",
	"05": "FIN_WAIT2", "06": "TIME_WAIT", "07": "CLOSE", "08": "CLOSE_WAIT",
	"09": "LAST_ACK", "0A": "LISTEN", "0B": "CLOSING",
}

// parseTCP reads /proc/net/tcp or tcp6.
func parseTCP(r io.Reader) ([]conn, error) {
	var out []conn
	s := bufio.NewScanner(r)
	first := true
	for s.Scan() {
		if first {
			first = false
			continue
		}
		f := strings.Fields(s.Text())
		if len(f) < 10 {
			continue
		}
		_, lport := hexAddr(f[1])
		rip, rport := hexAddr(f[2])
		state := tcpStates[strings.ToUpper(f[3])]
		if state == "" {
			state = f[3]
		}
		out = append(out, conn{localPort: lport, remote: rip + ":" + rport, state: state, inode: f[9]})
	}
	return out, s.Err()
}

// hexAddr turns "0100007F:1F90" into ("127.0.0.1", "8080"). IPv6 addresses
// are kept as their hex, which is enough to group by.
func hexAddr(s string) (ip, port string) {
	i := strings.IndexByte(s, ':')
	if i < 0 {
		return s, ""
	}
	p, err := strconv.ParseUint(s[i+1:], 16, 16)
	if err == nil {
		port = strconv.FormatUint(p, 10)
	}
	h := s[:i]
	if len(h) == 8 {
		v, err := strconv.ParseUint(h, 16, 32)
		if err == nil {
			// Little-endian on the hosts the monitor runs on.
			return fmt.Sprintf("%d.%d.%d.%d", v&0xff, v>>8&0xff, v>>16&0xff, v>>24&0xff), port
		}
	}
	return h, port
}

func limit(proc string) int {
	raw, err := os.ReadFile(filepath.Join(proc, "limits"))
	if err != nil {
		return 0
	}
	for _, line := range strings.Split(string(raw), "\n") {
		if strings.HasPrefix(line, "Max open files") {
			f := strings.Fields(strings.TrimPrefix(line, "Max open files"))
			if len(f) > 0 {
				n, _ := strconv.Atoi(f[0])
				return n
			}
		}
	}
	return 0
}
