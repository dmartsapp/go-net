package addr

import "testing"

// List works everywhere: every system has addresses.
func TestList(t *testing.T) {
	list, err := List()
	if err != nil {
		t.Fatal(err)
	}
	if len(list) == 0 {
		t.Error("no addresses at all")
	}
	for _, a := range list {
		if !a.Prefix.IsValid() || a.Index == 0 {
			t.Errorf("%+v", a)
		}
	}
}
