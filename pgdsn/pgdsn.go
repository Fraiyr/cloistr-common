// Package pgdsn quotes values for a Postgres connection string of the form
// "host=... password=...".
package pgdsn

import "strings"

var escape = strings.NewReplacer(`\`, `\\`, `'`, `\'`)

// Value is v quoted, for use behind the equals sign:
//
//	"host=" + pgdsn.Value(host) + " password=" + pgdsn.Value(password)
//
// Unquoted, a password with a space is cut there, and its rest is read as
// further settings: it can change where and how the service connects, and the
// driver quotes it in its error. Not for the postgres:// form, where
// url.UserPassword does the same.
func Value(v string) string { return "'" + escape.Replace(v) + "'" }
