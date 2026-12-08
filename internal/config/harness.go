package config

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"path/filepath"
	"strconv"
	"strings"
)

// Defaults for the harness settings (HARNESS.md).
const (
	DefaultGatewayURL       = "https://api.stav.ai"
	DefaultModelProxyListen = "127.0.0.1:8700"
)

// harnessSettings checks gateway_url, where the signed lists and the models are, and the settings
// that let the connector run tasks. Without harness_url it runs none, and the others are not
// allowed either: they would suggest it does.
func (c *Config) harnessSettings(f File) error {
	c.GatewayURL = DefaultGatewayURL
	if f.GatewayURL != "" {
		u, err := origin(f.GatewayURL)
		if err != nil || u.Scheme != "https" && !isLoopbackHost(u.Hostname()) {
			return errors.New("gateway_url must be https://host with no path (http:// only to a loopback address)")
		}
		c.GatewayURL = u.Scheme + "://" + u.Host
	}
	if f.HarnessURL == "" {
		if f.HarnessTokenFile != "" || f.ModelProxyListen != "" || f.ModelProxyURL != "" {
			return errors.New("harness_token_file, model_proxy_listen and model_proxy_url need harness_url")
		}
		if f.ScreenSocket != "" {
			return errors.New("screen_socket needs harness_url: there is no screen without tasks")
		}
		return nil
	}
	isUnix, err := checkHarnessURL(f.HarnessURL)
	if err != nil {
		return err
	}
	if f.HarnessTokenFile == "" && !isUnix {
		return errors.New("harness_token_file is required when harness_url is an http address")
	}
	if f.HarnessTokenFile != "" && !filepath.IsAbs(f.HarnessTokenFile) {
		return errors.New("harness_token_file must be an absolute path")
	}
	c.HarnessURL, c.HarnessTokenFile = strings.TrimSuffix(f.HarnessURL, "/"), f.HarnessTokenFile

	c.ModelProxyListen = DefaultModelProxyListen
	if f.ModelProxyListen != "" {
		c.ModelProxyListen = f.ModelProxyListen
	}
	if err := CheckListen(c.ModelProxyListen); err != nil {
		return fmt.Errorf("model_proxy_listen: %w", err)
	}
	c.ModelProxyURL = "http://" + c.ModelProxyListen
	if f.ModelProxyURL != "" {
		u, err := origin(f.ModelProxyURL)
		if err != nil {
			return errors.New("model_proxy_url must be http://host:port with no path")
		}
		c.ModelProxyURL = u.Scheme + "://" + u.Host
	}
	return c.screenSettings(f)
}

// DeclarationMissing is the code of the error when a screen is set up without the harness's
// promise to ask through the connector (HARNESS.md).
const DeclarationMissing = "harness_declaration_missing"

// screenSettings checks screen_socket. A screen is shown to a person, so the harness must never ask
// for an approval, a sign-in, an answer or a missing access on it: it asks through the connector's
// ask channel, and the operator says so with harness_asks_through_connector.
func (c *Config) screenSettings(f File) error {
	if f.ScreenSocket == "" {
		return nil
	}
	p, ok := strings.CutPrefix(f.ScreenSocket, "unix://")
	if !ok || !filepath.IsAbs(p) || strings.ContainsRune(p, 0) || filepath.Clean(p) == filepath.Dir(filepath.Clean(p)) {
		return errors.New("screen_socket must be unix:///absolute/path")
	}
	p = filepath.Clean(p)
	if inside(c.StateDir, p) {
		return errors.New("screen_socket must be outside state_dir: the harness's user connects to it")
	}
	if !f.HarnessAsksThroughConnector {
		return errors.New(DeclarationMissing + `: screen_socket is set, so add "harness_asks_through_connector": true ` +
			"once your harness sends every approval, sign-in, question and missing-access prompt through the connector's ask channel, never on its own screen")
	}
	c.ScreenSocket = p
	return nil
}

// inside reports whether p is dir or a path under it.
func inside(dir, p string) bool {
	rel, err := filepath.Rel(dir, p)
	return err == nil && rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator))
}

func checkHarnessURL(raw string) (isUnix bool, err error) {
	if p, ok := strings.CutPrefix(raw, "unix://"); ok {
		if !filepath.IsAbs(p) {
			return true, errors.New("harness_url: a unix address is unix:///absolute/path")
		}
		return true, nil
	}
	u, err := origin(raw)
	if err != nil || u.Scheme != "http" || u.Port() == "" {
		return false, errors.New("harness_url must be http://host:port or unix:///absolute/path")
	}
	// A name is checked when it is dialled.
	if ip, err := netip.ParseAddr(u.Hostname()); err == nil && !LocalAddr(ip) {
		return false, errors.New("harness_url must be on this machine or a private network")
	}
	return false, nil
}

// origin parses http(s)://host[:port] with nothing after it but one slash.
func origin(raw string) (*url.URL, error) {
	u, err := url.Parse(raw)
	if err != nil || u.Hostname() == "" || u.User != nil || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" ||
		u.Path != "" && u.Path != "/" || u.Scheme != "http" && u.Scheme != "https" {
		return nil, errors.New("not an origin")
	}
	return u, nil
}

func isLoopbackHost(h string) bool {
	if h == "localhost" {
		return true
	}
	ip, err := netip.ParseAddr(h)
	return err == nil && ip.IsLoopback()
}

// LocalAddr reports whether ip is a loopback or a private network address.
func LocalAddr(ip netip.Addr) bool {
	ip = ip.Unmap()
	return ip.IsLoopback() || ip.IsPrivate()
}

// CheckListen accepts ip:port where ip is a loopback or a private network address. Never every
// address (0.0.0.0): the model proxy spends the agent's Stav key, and the runner starts programs.
func CheckListen(addr string) error {
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return errors.New("must be ip:port")
	}
	ip, err := netip.ParseAddr(host)
	if err != nil || !LocalAddr(ip) {
		return errors.New("the address must be a loopback or a private network address, as numbers")
	}
	if n, err := strconv.Atoi(port); err != nil || n < 1 || n > 65535 {
		return errors.New("the port must be 1 to 65535")
	}
	return nil
}
