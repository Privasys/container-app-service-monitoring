// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0. See LICENSE.

package store

import (
	"context"
	"fmt"
	"strings"

	"github.com/dolthub/vitess/go/vt/sqlparser"
)

// The scoped view's guard.
//
// A statement of an app's view must keep to the app's rows by its form, not
// only by containing the app's id somewhere. The guard parses it with the
// same parser the SQL engine runs it through (dolthub's vitess), so a
// comment, a double-quoted string or anything else the engine reads is read
// the same way here, and checks the parsed statement. It allows exactly one
// statement, of these kinds:
//
//   - BEGIN, COMMIT and ROLLBACK, and SHOW TABLES;
//   - a SELECT, UPDATE or DELETE on one table, by name (no join, no comma
//     list, no subquery, no derived table, no WITH, no UNION), whose WHERE
//     clause is a conjunction (AND, possibly in parentheses) one of whose
//     terms is `app` = '<the app>', with no OR, XOR or NOT anywhere in it,
//     so the condition holds for every row the statement reaches;
//   - an UPDATE that does not set `app`;
//   - an INSERT of one row of values, whose `app` column's own value is the
//     app, with no ON DUPLICATE KEY UPDATE and no SELECT.
//
// Anything else is refused with ErrUnscopedStatement.

// scopedStatement reports why a statement is not one a view of app may run,
// or "" when it is.
func scopedStatement(stmt, app string) string {
	parsed, next, err := sqlparser.ParseOne(context.Background(), stmt)
	if err != nil {
		return "it cannot be parsed: " + err.Error()
	}
	if rest := strings.TrimSpace(stmt[next:]); rest != "" && rest != ";" {
		return "it is more than one statement"
	}
	switch s := parsed.(type) {
	case *sqlparser.Begin, *sqlparser.Commit, *sqlparser.Rollback:
		return ""
	case *sqlparser.Show:
		if strings.EqualFold(s.Type, "tables") {
			return ""
		}
		return "it is a SHOW other than SHOW TABLES"
	case *sqlparser.Select:
		if s.With != nil || s.Into != nil || s.Having != nil {
			return "it uses WITH, INTO or HAVING"
		}
		if why := oneTable(s.From); why != "" {
			return why
		}
		if why := noNesting(s); why != "" {
			return why
		}
		return ownRows(s.Where, app)
	case *sqlparser.Update:
		if s.With != nil {
			return "it uses WITH"
		}
		if why := oneTable(s.TableExprs); why != "" {
			return why
		}
		if why := noNesting(s); why != "" {
			return why
		}
		for _, e := range s.Exprs {
			if e.Name != nil && e.Name.Name.EqualString("app") {
				return "it sets the app"
			}
		}
		return ownRows(s.Where, app)
	case *sqlparser.Delete:
		if s.With != nil || len(s.Targets) > 0 {
			return "it uses WITH or deletes from named targets"
		}
		if why := oneTable(s.TableExprs); why != "" {
			return why
		}
		if why := noNesting(s); why != "" {
			return why
		}
		return ownRows(s.Where, app)
	case *sqlparser.Insert:
		return insertedApp(s, app)
	}
	return fmt.Sprintf("a %T is not a statement an app's view runs", parsed)
}

// oneTable requires the FROM (or the UPDATE's or DELETE's table list) to be
// exactly one table, named.
func oneTable(from sqlparser.TableExprs) string {
	if len(from) != 1 {
		return "it reads more than one table"
	}
	t, ok := from[0].(*sqlparser.AliasedTableExpr)
	if !ok {
		return "its table is a join or in parentheses"
	}
	if _, ok := t.Expr.(sqlparser.TableName); !ok {
		return "its table is not a named table"
	}
	if t.AsOf != nil || t.Lateral {
		return "its table is read AS OF or LATERAL"
	}
	return ""
}

// noNesting refuses anything that could reach another row set: a
// subquery, a join, a derived table, a set operation, EXISTS.
func noNesting(node sqlparser.SQLNode) string {
	why := ""
	_ = sqlparser.Walk(func(n sqlparser.SQLNode) (bool, error) {
		switch n.(type) {
		case *sqlparser.Subquery, *sqlparser.JoinTableExpr, *sqlparser.ParenTableExpr,
			*sqlparser.SetOp, *sqlparser.ExistsExpr, *sqlparser.ParenSelect, *sqlparser.ValuesStatement,
			*sqlparser.JSONTableExpr, *sqlparser.TableFuncExpr:
			why = fmt.Sprintf("it holds a %T", n)
			return false, nil
		}
		return why == "", nil
	}, node)
	return why
}

// ownRows requires a WHERE clause that is a conjunction with the app's
// condition as one of its terms, and no OR, XOR or NOT in it.
func ownRows(where *sqlparser.Where, app string) string {
	if where == nil || where.Expr == nil {
		return "it has no WHERE clause"
	}
	why := ""
	_ = sqlparser.Walk(func(n sqlparser.SQLNode) (bool, error) {
		switch n.(type) {
		case *sqlparser.OrExpr, *sqlparser.XorExpr, *sqlparser.NotExpr:
			why = "its WHERE clause uses OR, XOR or NOT"
			return false, nil
		}
		return why == "", nil
	}, where.Expr)
	if why != "" {
		return why
	}
	for _, term := range conjuncts(where.Expr) {
		if isAppCondition(term, app) {
			return ""
		}
	}
	return "its WHERE clause does not hold the app's condition at its top"
}

func conjuncts(e sqlparser.Expr) []sqlparser.Expr {
	switch x := e.(type) {
	case *sqlparser.AndExpr:
		return append(conjuncts(x.Left), conjuncts(x.Right)...)
	case *sqlparser.ParenExpr:
		return conjuncts(x.Expr)
	}
	return []sqlparser.Expr{e}
}

func isAppCondition(e sqlparser.Expr, app string) bool {
	c, ok := e.(*sqlparser.ComparisonExpr)
	if !ok || c.Operator != sqlparser.EqualStr || c.Escape != nil {
		return false
	}
	col, ok := c.Left.(*sqlparser.ColName)
	if !ok || !col.Name.EqualString("app") {
		return false
	}
	val, ok := c.Right.(*sqlparser.SQLVal)
	return ok && val.Type == sqlparser.StrVal && string(val.Val) == app
}

// insertedApp checks that an INSERT writes one row of values whose `app` is
// the app's.
func insertedApp(s *sqlparser.Insert, app string) string {
	if s.With != nil || len(s.OnDup) > 0 || !strings.EqualFold(strings.TrimSpace(s.Action), "insert") {
		return "it is an INSERT with WITH, ON DUPLICATE KEY UPDATE, or a REPLACE"
	}
	var values sqlparser.Values
	switch rows := s.Rows.(type) {
	case sqlparser.Values:
		values = rows
	case *sqlparser.AliasedValues:
		if !rows.As.IsEmpty() || len(rows.Columns) > 0 {
			return "its values are aliased"
		}
		values = rows.Values
	case sqlparser.AliasedValues:
		if !rows.As.IsEmpty() || len(rows.Columns) > 0 {
			return "its values are aliased"
		}
		values = rows.Values
	default:
		return "it does not insert values"
	}
	if len(values) != 1 {
		return "it inserts more than one row"
	}
	if why := noNesting(values); why != "" {
		return why
	}
	row := values[0]
	if len(row) != len(s.Columns) {
		return "its values do not match its columns"
	}
	for i, c := range s.Columns {
		if c.EqualString("app") {
			val, ok := row[i].(*sqlparser.SQLVal)
			if ok && val.Type == sqlparser.StrVal && string(val.Val) == app {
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
