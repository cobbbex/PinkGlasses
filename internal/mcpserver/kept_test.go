package mcpserver

import "testing"

// The kept-body resource passes its URI's tail to the API. Only the one
// shape it is for may get through: anything else could steer the request at
// another route under the token's authority.
func TestKeptBodyPath(t *testing.T) {
	id := "6f1c2a8e-3b4d-4e5f-8a9b-0c1d2e3f4a5b"
	ok := []string{id + "/responses/" + id + "/body", id + "/responses/" + id + "/chain"}
	bad := []string{
		id + "/responses/" + id + "/other",
		id + "/screenshot",
		id + "/responses/" + id + "/body?x=1",
		id + "/responses/../../tokens/body",
		"../../tokens",
		id + "/responses/" + id + "/body/../../../../tokens",
		"",
	}
	for _, p := range ok {
		if !keptBodyPath.MatchString(p) {
			t.Errorf("refused %q", p)
		}
	}
	for _, p := range bad {
		if keptBodyPath.MatchString(p) {
			t.Errorf("accepted %q", p)
		}
	}
}
