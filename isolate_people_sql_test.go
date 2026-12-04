//go:build !nosql && !nowebdav && !windows

package main

import (
	"database/sql"
	"fmt"
	"strings"
	"testing"
)

// With a database directory the people can change under the running children,
// so a SIGHUP is seen to make them read it again.
func init() {
	isolatedPeople = func(t *testing.T, dir string) (string, func(int) error) {
		dsn := sqliteWith(t, dir, `
create table staff (login text primary key, secret text);
insert into staff values ('alice', 'hunter2');
`)
		db, err := sql.Open("sqlite", strings.TrimSpace(readFile(t, dsn)))
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { db.Close() })
		block := fmt.Sprintf(`users "sql" {
  driver   = "sqlite"
  dsn_file = %q
  users    = "select login, secret from staff"
}`, hclPath(dsn))
		return block, func(i int) error {
			_, err := db.Exec(fmt.Sprintf(`insert into staff values ('bob%d', 'swordfish')`, i))
			return err
		}
	}
}
