package pgdsn

import "testing"

func TestValue(t *testing.T) {
	for in, want := range map[string]string{
		"":                     `''`,
		"plain":                `'plain'`,
		"two words":            `'two words'`,
		"x sslmode=disable":    `'x sslmode=disable'`,
		`it's`:                 `'it\'s'`,
		`back\slash`:           `'back\\slash'`,
		`end\`:                 `'end\\'`,
		`\' host=evil.example`: `'\\\' host=evil.example'`,
		"new\nline":            "'new\nline'",
	} {
		if got := Value(in); got != want {
			t.Errorf("%q: got %s, want %s", in, got, want)
		}
	}
}
