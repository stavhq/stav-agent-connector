package config

import (
	"strings"
	"testing"
)

func TestScreenSettings(t *testing.T) {
	const h = `"harness_url":"unix:///run/r.sock","state_dir":"/var/lib/c",`
	c, err := parse(t, `{"access":[],`+h+`"screen_socket":"unix:///run/stav-agent-screen//screen.sock","harness_asks_through_connector":true,`+base+`}`)
	if err != nil {
		t.Fatal(err)
	}
	if c.ScreenSocket != "/run/stav-agent-screen/screen.sock" {
		t.Fatal(c.ScreenSocket)
	}
	for body, ok := range map[string]bool{
		`"harness_asks_through_connector":true`:                                                   true, // no effect without a screen
		`"harness_asks_through_connector":false`:                                                  true,
		h + `"harness_asks_through_connector":true`:                                               true,
		`"screen_socket":"unix:///run/s.sock","harness_asks_through_connector":true`:              false, // no tasks
		h + `"screen_socket":"/run/s.sock","harness_asks_through_connector":true`:                 false,
		h + `"screen_socket":"unix://run/s.sock","harness_asks_through_connector":true`:           false,
		h + `"screen_socket":"unix:///var/lib/c/s.sock","harness_asks_through_connector":true`:    false,
		h + `"screen_socket":"unix:///var/lib/c","harness_asks_through_connector":true`:           false,
		h + `"screen_socket":"unix:///var/lib/x/../c/s","harness_asks_through_connector":true`:    false,
		h + `"screen_socket":"unix:///var/lib/c2/s.sock","harness_asks_through_connector":true`:   true,
		h + `"screen_socket":"unix:///var/lib/c/../s.sock","harness_asks_through_connector":true`: true,
		h + `"screen_socket":"unix:///run/s.sock","harness_asks_through_connector":"yes"`:         false,
	} {
		if _, err := parse(t, `{"access":[],`+body+`,`+base+`}`); (err == nil) != ok {
			t.Errorf("%s: err %v, want ok %v", body, err, ok)
		}
	}
}

func TestTheDeclarationIsRequired(t *testing.T) {
	const h = `"harness_url":"unix:///run/r.sock","screen_socket":"unix:///run/s.sock",`
	for _, decl := range []string{``, `"harness_asks_through_connector":false,`} {
		_, err := parse(t, `{"access":[],`+h+decl+base+`}`)
		if err == nil || !strings.Contains(err.Error(), "harness_declaration_missing") || !strings.Contains(err.Error(), `"harness_asks_through_connector": true`) {
			t.Fatalf("%q: %v", decl, err)
		}
	}
}

func TestAStateDirOverrideKeepsTheScreenOut(t *testing.T) {
	c, err := parse(t, `{"access":[],"harness_url":"unix:///run/r.sock","screen_socket":"unix:///srv/c/screen.sock","harness_asks_through_connector":true,`+base+`}`)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := StateDirFrom("/srv/c", c); err == nil {
		t.Fatal("a state directory around the screen socket is accepted")
	}
	if _, err := StateDirFrom("/srv/c/screen.sock", c); err == nil {
		t.Fatal("the screen socket as the state directory is accepted")
	}
	if d, err := StateDirFrom("/srv/other", c); err != nil || d != "/srv/other" {
		t.Fatal(d, err)
	}
}
