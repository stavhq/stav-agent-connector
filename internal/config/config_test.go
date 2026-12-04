package config

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/stavhq/stav-agent-connector/internal/definition"
)

const base = `"harness_user":"4242","probe_result_file":"/var/lib/probe/result.json"`

func parse(t *testing.T, body string) (*Config, error) {
	t.Helper()
	def, err := definition.V1()
	if err != nil {
		t.Fatal(err)
	}
	return Parse([]byte(body), def)
}

func TestAccessIsSortedUniqueAndForbiddenIsSplit(t *testing.T) {
	c, err := parse(t, `{"access":["postgres.read","web.fetch","git.read","postgres.read"],`+base+`}`)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(c.Access, []string{"git.read", "postgres.read"}) || !slices.Equal(c.Forbidden, []string{"web.fetch"}) {
		t.Fatalf("%v %v", c.Access, c.Forbidden)
	}
}

func TestRefusedSettings(t *testing.T) {
	for name, body := range map[string]string{
		"unknown code":            `{"access":["ssh.read"],` + base + `}`,
		"no access":               `{` + base + `}`,
		"unknown key":             `{"access":[],"acess":[],` + base + `}`,
		"a key twice":             `{"access":[],"access":["git.read"],` + base + `}`,
		"no harness user":         `{"access":[],"probe_result_file":"/p/r.json"}`,
		"relative result":         `{"access":[],"harness_user":"4242","probe_result_file":"r.json"}`,
		"result in the state dir": `{"access":[],"state_dir":"/s","harness_user":"4242","probe_result_file":"/s/r.json"}`,
		"plain relay":             `{"access":[],"relay_url":"ws://relay.example/agent",` + base + `}`,
		"not a place read code":   `{"access":[],"egress_hosts":[{"host":"a.example","port":443,"read_code":"postgres.read"}],` + base + `}`,
		"built-in host loosened":  `{"access":[],"egress_hosts":[{"host":"Example.com","port":443,"read_code":"github.read"}],` + base + `}`,
		"bad port":                `{"access":[],"egress_hosts":[{"host":"a.example","port":0}],` + base + `}`,
	} {
		if _, err := parse(t, body); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestRelayURL(t *testing.T) {
	for u, ok := range map[string]bool{
		DefaultRelayURL: true, "ws://127.0.0.1:9/agent": true, "ws://localhost:9/agent": true, "ws://[::1]:9/agent": true,
		"ws://10.0.0.1/agent": false, "https://relay.example/agent": false, "wss://u:p@relay.example/agent": false, "": false,
	} {
		if (CheckRelayURL(u) == nil) != ok {
			t.Errorf("%q: want %v", u, ok)
		}
	}
	t.Setenv("STAV_AGENT_RELAY_URL", "wss://env.example/agent")
	if u, _ := RelayFrom("", &Config{RelayURL: "wss://file.example/agent"}); u != "wss://env.example/agent" {
		t.Fatal(u)
	}
	if u, _ := RelayFrom("wss://flag.example/agent", nil); u != "wss://flag.example/agent" {
		t.Fatal(u)
	}
}

func TestWatchURL(t *testing.T) {
	for in, want := range map[string]string{
		DefaultRelayURL:                "wss://relay.stav.ai/watch",
		"ws://127.0.0.1:9/agent":       "ws://127.0.0.1:9/watch",
		"wss://r.example:8443/a/agent": "wss://r.example:8443/a/watch",
		"wss://r.example":              "",
		"wss://r.example/agent/":       "",
		"wss://agent":                  "",
		"wss://r.example/my-agent":     "",
	} {
		if got, err := WatchURL(in); got != want || (err == nil) != (want != "") {
			t.Errorf("%s: %q %v", in, got, err)
		}
	}
}

func TestPortalURL(t *testing.T) {
	for in, want := range map[string]string{
		``:                                       "https://stav.ai",
		`"portal_url":"https://portal.example",`: "https://portal.example",
		`"portal_url":"http://portal.example",`:  "",
		`"portal_url":"https://stav.ai/app",`:    "",
	} {
		c, err := parse(t, `{"access":[],`+in+base+`}`)
		if (err == nil) != (want != "") || err == nil && c.Portal.Origin != want {
			t.Errorf("%s: %+v %v", in, c, err)
		}
	}
}

func TestBuiltInReadCodesAreOnTheDefinition(t *testing.T) {
	def, _ := definition.V1()
	codes := PlaceReadCodes(def)
	covered := map[string]bool{}
	for _, h := range BuiltInHosts {
		for _, c := range h.anyOf {
			if !codes[c] {
				t.Errorf("%s: %s is not a place read code", h.Host, c)
			}
			covered[c] = true
		}
	}
	for c := range codes {
		if !covered[c] {
			t.Errorf("no built-in host for %s", c)
		}
	}
	if codes["postgres.read"] || !codes["email.read"] {
		t.Fatalf("%v", codes)
	}
}

func TestLoadRefusesAWritableFile(t *testing.T) {
	def, _ := definition.V1()
	p := filepath.Join(t.TempDir(), "config.json")
	os.WriteFile(p, []byte(`{"access":[],`+base+`}`), 0o644)
	if _, err := Load(p, def); err != nil {
		t.Fatal(err)
	}
	os.Chmod(p, 0o666)
	if _, err := Load(p, def); err == nil || !strings.Contains(err.Error(), "chmod") {
		t.Fatalf("got %v", err)
	}
}

func TestExampleSettings(t *testing.T) {
	raw, err := os.ReadFile("../../packaging/config.example.json")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := parse(t, string(raw)); err != nil {
		t.Fatal(err)
	}
}

func TestHarnessSettings(t *testing.T) {
	const tok = `"harness_token_file":"/t",`
	c, err := parse(t, `{"access":[],"harness_url":"http://127.0.0.1:8600",`+tok+base+`}`)
	if err != nil {
		t.Fatal(err)
	}
	if c.GatewayURL != "https://api.stav.ai" || c.ModelProxyListen != "127.0.0.1:8700" || c.ModelProxyURL != "http://127.0.0.1:8700" {
		t.Fatalf("%+v", c)
	}
	for body, ok := range map[string]bool{
		`"harness_url":"unix:///run/r.sock"`:                                      true,
		`"harness_url":"http://runner:8600",` + tok[:len(tok)-1]:                  true,
		`"harness_url":"http://10.1.2.3:8600",` + tok[:len(tok)-1]:                true,
		`"harness_url":"unix:///r","model_proxy_listen":"172.20.0.2:8700"`:        true,
		`"harness_url":"unix:///r","gateway_url":"http://127.0.0.1:9"`:            true,
		`"harness_url":"http://127.0.0.1:8600"`:                                   false, // no token
		`"harness_url":"http://8.8.8.8:8600",` + tok[:len(tok)-1]:                 false,
		`"harness_url":"http://169.254.169.254:80",` + tok[:len(tok)-1]:           false,
		`"harness_url":"https://127.0.0.1:8600",` + tok[:len(tok)-1]:              false,
		`"harness_url":"http://127.0.0.1:8600/x",` + tok[:len(tok)-1]:             false,
		`"harness_url":"unix://r"`:                                                false,
		`"harness_url":"unix:///r","harness_token_file":"t"`:                      false,
		`"harness_url":"unix:///r","gateway_url":"http://api.example"`:            false,
		`"harness_url":"unix:///r","gateway_url":"https://api.example/v1"`:        false,
		`"harness_url":"unix:///r","model_proxy_listen":"0.0.0.0:8700"`:           false,
		`"harness_url":"unix:///r","model_proxy_listen":"[::]:8700"`:              false,
		`"harness_url":"unix:///r","model_proxy_listen":":8700"`:                  false,
		`"harness_url":"unix:///r","model_proxy_listen":"localhost:8700"`:         false,
		`"harness_url":"unix:///r","model_proxy_listen":"1.2.3.4:8700"`:           false,
		`"harness_url":"unix:///r","model_proxy_listen":"127.0.0.1:0"`:            false,
		`"harness_url":"unix:///r","model_proxy_url":"http://u:p@connector:8700"`: false,
		`"gateway_url":"https://api.example"`:                                     true, // the signed lists, also with no harness
		`"model_proxy_listen":"127.0.0.1:8700"`:                                   false,
	} {
		if _, err := parse(t, `{"access":[],`+body+`,`+base+`}`); (err == nil) != ok {
			t.Errorf("%s: err %v, want ok %v", body, err, ok)
		}
	}
}
