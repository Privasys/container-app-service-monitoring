// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0. See LICENSE.

package store

import (
	"fmt"
	"strings"
)

// The scoped view's guard.
//
// A statement of an app's view must keep to the app's rows by its form, not
// only by containing the app's id somewhere. The guard reads the statement
// as tokens (string literals and quoted identifiers are tokens of their own,
// so nothing inside them counts) and allows:
//
//   - BEGIN, COMMIT, ROLLBACK and SHOW, which touch no row;
//   - a SELECT, UPDATE or DELETE whose WHERE clause starts with the app's
//     condition, `app` = '<id>', followed by AND, ORDER, GROUP, LIMIT or
//     the end, and which has no OR, no NOT, no UNION, no JOIN, no second
//     SELECT and no second statement, so the condition holds for every row
//     the statement reaches;
//   - an INSERT of one row whose `app` column's own value is the app's id.
//
// Anything else is refused with ErrUnscopedStatement.

type token struct {
	text    string // upper-cased for words; as written for literals
	literal bool   // a string or binary literal
	ident   bool   // a back-quoted identifier, unquoted in text
}

// tokenize splits a statement into words, literals, quoted identifiers and
// punctuation. It returns false for a statement it cannot read (an
// unterminated quote).
func tokenize(stmt string) ([]token, bool) {
	var out []token
	i := 0
	for i < len(stmt) {
		c := stmt[i]
		switch {
		case c == ' ' || c == '\t' || c == '\n' || c == '\r':
			i++
		case c == '\'' || ((c == 'X' || c == 'x') && i+1 < len(stmt) && stmt[i+1] == '\''):
			start := i
			if c != '\'' {
				i++
			}
			i++
			closed := false
			for i < len(stmt) {
				if stmt[i] == '\\' {
					i += 2
					continue
				}
				if stmt[i] == '\'' {
					if i+1 < len(stmt) && stmt[i+1] == '\'' {
						i += 2
						continue
					}
					i++
					closed = true
					break
				}
				i++
			}
			if !closed {
				return nil, false
			}
			out = append(out, token{text: stmt[start:i], literal: true})
		case c == '`':
			j := i + 1
			var b strings.Builder
			closed := false
			for j < len(stmt) {
				if stmt[j] == '`' {
					if j+1 < len(stmt) && stmt[j+1] == '`' {
						b.WriteByte('`')
						j += 2
						continue
					}
					closed = true
					j++
					break
				}
				b.WriteByte(stmt[j])
				j++
			}
			if !closed {
				return nil, false
			}
			out = append(out, token{text: strings.ToLower(b.String()), ident: true})
			i = j
		case isWordByte(c):
			j := i
			for j < len(stmt) && isWordByte(stmt[j]) {
				j++
			}
			out = append(out, token{text: strings.ToUpper(stmt[i:j])})
			i = j
		default:
			// Two-character operators stay together; anything else is one.
			if i+1 < len(stmt) && strings.Contains("<>=!|&", string(c)) && strings.Contains("=>|&", string(stmt[i+1])) {
				out = append(out, token{text: stmt[i : i+2]})
				i += 2
				continue
			}
			out = append(out, token{text: string(c)})
			i++
		}
	}
	return out, true
}

func isWordByte(c byte) bool {
	return c == '_' || c == '.' || c == '-' || (c >= '0' && c <= '9') || (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')
}

// scopedStatement reports why a statement is not one a view of app may run,
// or "" when it is.
func scopedStatement(stmt, app string) string {
	toks, ok := tokenize(stmt)
	if !ok || len(toks) == 0 {
		return "it cannot be read"
	}
	switch toks[0].text {
	case "BEGIN", "COMMIT", "ROLLBACK", "SHOW":
		if len(toks) > 0 && !toks[0].literal && !toks[0].ident {
			return ""
		}
	}
	selects := 0
	for _, t := range toks {
		if t.literal || t.ident {
			continue
		}
		switch t.text {
		case "OR", "NOT", "UNION", "JOIN", "||", ";", "XOR", "INTERSECT", "EXCEPT":
			return "it uses " + t.text
		case "SELECT":
			selects++
		}
	}
	if selects > 1 {
		return "it has a second SELECT"
	}
	want := Lit(app)
	switch toks[0].text {
	case "SELECT", "UPDATE", "DELETE":
		for i, t := range toks {
			if t.literal || t.ident || t.text != "WHERE" {
				continue
			}
			if i+3 < len(toks) && toks[i+1].ident && toks[i+1].text == "app" &&
				toks[i+2].text == "=" && toks[i+3].literal && toks[i+3].text == want {
				if i+4 == len(toks) {
					return ""
				}
				switch toks[i+4].text {
				case "AND", "ORDER", "GROUP", "LIMIT":
					return ""
				}
			}
			return "its WHERE clause does not start with the app's condition"
		}
		return "it has no WHERE clause starting with the app's condition"
	case "INSERT":
		return insertedApp(toks, want)
	}
	return "it is not a statement an app's view runs"
}

// insertedApp checks that an INSERT writes one row whose `app` is the app's.
func insertedApp(toks []token, want string) string {
	// INSERT INTO `t` ( cols ) VALUES ( vals )
	if len(toks) < 4 || toks[1].text != "INTO" || !toks[2].ident || toks[3].text != "(" {
		return "it is not an INSERT the guard reads"
	}
	i := 4
	var cols []string
	for ; i < len(toks) && toks[i].text != ")"; i++ {
		if toks[i].text == "," {
			continue
		}
		if !toks[i].ident {
			return "its columns are not plain names"
		}
		cols = append(cols, toks[i].text)
	}
	if i+2 >= len(toks) || toks[i+1].text != "VALUES" || toks[i+2].text != "(" {
		return "it is not an INSERT of values"
	}
	i += 3
	var vals [][]token
	var cur []token
	depth := 0
	for ; i < len(toks); i++ {
		t := toks[i]
		if !t.literal && !t.ident {
			switch t.text {
			case "(":
				depth++
			case ")":
				if depth == 0 {
					vals = append(vals, cur)
					i++
					goto done
				}
				depth--
			case ",":
				if depth == 0 {
					vals = append(vals, cur)
					cur = nil
					continue
				}
			}
		}
		cur = append(cur, t)
	}
	return "its values are not closed"
done:
	if i != len(toks) {
		return "it inserts more than one row"
	}
	if len(vals) != len(cols) {
		return "its values do not match its columns"
	}
	for k, c := range cols {
		if c == "app" {
			if len(vals[k]) == 1 && vals[k][0].literal && vals[k][0].text == want {
				return ""
			}
			return "its app is not the view's"
		}
	}
	return "it does not name its app"
}

func (t *Tx) guardStatement(stmt string) error {
	if why := scopedStatement(stmt, t.app); why != "" {
		return fmt.Errorf("%w %q: %s (%s)", ErrUnscopedStatement, t.app, why, truncate(stmt, 160))
	}
	return nil
}
