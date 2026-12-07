package config

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"flag"
	"log/slog"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"
)

func write(t *testing.T, content string, perm os.FileMode) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "weed.toml")
	if err := os.WriteFile(path, []byte(content), perm); err != nil {
		t.Fatal(err)
	}
	return path
}

// Every field of Config has exactly one key in the file
func TestEveryFieldHasAKey(t *testing.T) {
	c := &Config{}
	keys := make(map[any]string)
	for _, s := range c.sections() {
		for _, o := range s.options {
			if other, ok := keys[o.value]; ok {
				t.Errorf("%s.%s and %s set the same field", s.name, o.key, other)
			}
			keys[o.value] = s.name + "." + o.key
		}
	}
	v := reflect.ValueOf(c).Elem()
	for i := range v.NumField() {
		if _, ok := keys[v.Field(i).Addr().Interface()]; !ok {
			t.Errorf("Config.%s has no key in the configuration file", v.Type().Field(i).Name)
		}
	}
}

// weed config prints a file that gives the defaults
func TestExample(t *testing.T) {
	c, err := Load(write(t, Example(), 0600))
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(c, Default()) {
		t.Errorf("the example gives\n%+v\nnot the defaults\n%+v", c, Default())
	}
	if err := Default().Validate(); err != nil {
		t.Errorf("the defaults are not valid: %v", err)
	}
}

func TestLoad(t *testing.T) {
	c, err := Load(write(t, `
[server]
port = 8443
dir = "/data"

[tls]
enabled = true

[tpc]
enabled = true
stall_timeout = "90s"

[unix_users]
cgroup_limits = ["memory.max=8G", "pids.max=1000"]
`, 0644))
	if err != nil {
		t.Fatal(err)
	}
	want := Default()
	want.Port, want.Directory, want.TLS, want.TPC, want.TPCStallTimeout = 8443, "/data", true, true, 90*time.Second
	want.WorkerCgroupLimits = []string{"memory.max=8G", "pids.max=1000"}
	if !reflect.DeepEqual(c, want) {
		t.Errorf("got\n%+v\nwant\n%+v", c, want)
	}

	for name, tc := range map[string]struct{ content, err string }{
		"unknown section":  {"[serve]\nport = 1\n", "unknown section [serve]"},
		"unknown key":      {"[server]\nprot = 1\n", "unknown option server.prot"},
		"top-level key":    {"port = 1\n", "unknown section [port]"},
		"wrong type":       {"[server]\nport = \"8443\"\n", "server.port"},
		"bad duration":     {"[tpc]\nstall_timeout = \"2 minutes\"\n", "tpc.stall_timeout"},
		"nested table":     {"[server.tls]\nenabled = true\n", "unknown option server.tls"},
		"invalid TOML":     {"[server\n", "weed.toml"},
		"duplicate key":    {"[server]\nport = 1\nport = 2\n", "weed.toml"},
		"duplicate table":  {"[server]\nport = 1\n[server]\ndir = \"/\"\n", "weed.toml"},
		"secret, readable": {"[macaroons]\nsecret_key = \"0123456789abcdef0123456789abcdef\"\n", "every user can read it"},
		"OIDC secret":      {"[oidc]\nclient_secret = \"s\"\n", "every user can read it"},
	} {
		t.Run(name, func(t *testing.T) {
			_, err := Load(write(t, tc.content, 0644))
			if err == nil || !strings.Contains(err.Error(), tc.err) {
				t.Errorf("got %v, want an error with %q", err, tc.err)
			}
		})
	}

	// Secrets in a file only its owner (and group) can read
	c, err = Load(write(t, "[macaroons]\nenabled = true\nsecret_key = \"0123456789abcdef0123456789abcdef\"\n", 0640))
	if err != nil || c.MacaroonSecretKey != "0123456789abcdef0123456789abcdef" {
		t.Errorf("got %v, %v", c, err)
	}
	if _, err := Load(filepath.Join(t.TempDir(), "missing.toml")); err == nil {
		t.Error("a missing file was accepted")
	}
}

func TestFromArgs(t *testing.T) {
	c, src, err := FromArgs(nil)
	if err != nil || !reflect.DeepEqual(c, QuickStart()) || src != (Source{}) {
		t.Fatalf("without -config: %+v, %+v, %v", c, src, err)
	}
	if err := c.Validate(); err != nil || !c.Anonymous || c.Address != "127.0.0.1" {
		t.Errorf("without -config: anonymous %t on %q: %v", c.Anonymous, c.Address, err)
	}

	path := write(t, "[server]\nport = 8443\n", 0600)
	for _, args := range [][]string{{"-config", path}, {"--config=" + path}} {
		c, src, err = FromArgs(args)
		if err != nil || c.Port != 8443 || c.Anonymous || c.Address != "" || src.Path != path {
			t.Errorf("%q: %+v, %+v, %v", args, c, src, err)
		}
	}

	if _, _, err := FromArgs([]string{"-h"}); !errors.Is(err, flag.ErrHelp) {
		t.Errorf("-h: %v", err)
	}
	// The flags weed had before configuration files
	if _, _, err := FromArgs([]string{"-port", "8443"}); !errors.Is(err, ErrUsage) {
		t.Errorf("-port: %v", err)
	}
	if _, _, err := FromArgs([]string{"-config", path, "/data"}); err == nil || !strings.Contains(err.Error(), "weed config") {
		t.Errorf("an argument: %v", err)
	}
}

// Read says which file, with which content, a configuration comes from
func TestRead(t *testing.T) {
	content := "[server]\nport = 8443\n"
	path := write(t, content, 0600)
	t.Chdir(filepath.Dir(path))
	c, src, err := Read(filepath.Base(path))
	sum := sha256.Sum256([]byte(content))
	if err != nil || c.Port != 8443 || src.Path != path || src.SHA256 != hex.EncodeToString(sum[:]) {
		t.Fatalf("%+v, %+v, %v", c, src, err)
	}
	if _, _, err := Read("missing.toml"); err == nil {
		t.Error("a missing file was read")
	}
}

// Settings and log records never show secrets, but say whether they are set
func TestSettings(t *testing.T) {
	for key := range secrets {
		found := false
		for _, s := range Default().Settings() {
			found = found || s.Section+"."+s.Key == key
		}
		if !found {
			t.Errorf("secret %s is not an option", key)
		}
	}

	c := Default()
	c.MacaroonSecretKey, c.Port, c.TPCStallTimeout = "0123456789abcdef0123456789abcdef", 8443, 90*time.Second
	values := map[string]any{}
	for _, s := range c.Settings() {
		values[s.Section+"."+s.Key] = s.Value
	}
	for key, want := range map[string]any{
		"macaroons.secret_key": "<redacted>", "oidc.client_secret": "", "server.port": 8443,
		"tpc.stall_timeout": "1m30s", "server.reload_interval": "1h", "oidc.scopes": []string{"openid", "storage.read:/"},
	} {
		if !reflect.DeepEqual(values[key], want) {
			t.Errorf("%s = %#v, want %#v", key, values[key], want)
		}
	}
	if len(values) != len(c.Settings()) {
		t.Error("two options have the same name")
	}

	var buf bytes.Buffer
	slog.New(slog.NewTextHandler(&buf, nil)).Info("configuration", "config", c)
	if out := buf.String(); strings.Contains(out, c.MacaroonSecretKey) ||
		!strings.Contains(out, "config.macaroons.secret_key=<redacted>") || !strings.Contains(out, "config.server.port=8443") {
		t.Errorf("log record %s", out)
	}
}

func TestChanged(t *testing.T) {
	a, b := Default(), Default()
	if keys := Changed(a, b); len(keys) != 0 {
		t.Errorf("defaults differ: %v", keys)
	}
	b.Port, b.MacaroonSecretKey, b.WorkerCgroupLimits = 1, "secret", []string{"pids.max=10"}
	a.OIDCScopes = nil
	b.OIDCScopes = []string{} // empty either way
	if keys := Changed(a, b); !reflect.DeepEqual(keys, []string{"server.port", "macaroons.secret_key", "unix_users.cgroup_limits"}) {
		t.Errorf("changed %v", keys)
	}
}

func TestValidate(t *testing.T) {
	for name, tc := range map[string]struct {
		mod func(*Config)
		err string // "" when valid
	}{
		"anonymous on 127.0.0.1": {func(c *Config) { c.Anonymous, c.Address = true, "127.0.0.1" }, ""},
		"anonymous on ::1":       {func(c *Config) { c.Anonymous, c.Address = true, "::1" }, ""},
		"anonymous on localhost": {func(c *Config) { c.Anonymous, c.Address = true, "localhost" }, ""},
		"anonymous everywhere":   {func(c *Config) { c.Anonymous = true }, "loopback"},
		"anonymous on 0.0.0.0":   {func(c *Config) { c.Anonymous, c.Address = true, "0.0.0.0" }, "loopback"},
		"anonymous on a host":    {func(c *Config) { c.Anonymous, c.Address = true, "weed.example.org" }, "loopback"},
		"x509 without tls":       {func(c *Config) { c.X509Auth, c.CACert = true, "ca.pem" }, "x509 needs tls"},
		"crl mode":               {func(c *Config) { c.CRLMode = "sometimes" }, "x509.crl_mode"},
		"cgroup limits": {func(c *Config) {
			c.WorkerCgroupLimits = []string{"memory.max=8G", "cpu.weight=100", "io.max=8:0 rbps=1048576"}
		}, ""},
		"cgroup limit without =":       {func(c *Config) { c.WorkerCgroupLimits = []string{"memory.max"} }, "cgroup_limits"},
		"cgroup limit on cgroup.procs": {func(c *Config) { c.WorkerCgroupLimits = []string{"cgroup.procs=1"} }, "cgroup_limits"},
		"cgroup limit outside":         {func(c *Config) { c.WorkerCgroupLimits = []string{"../x.max=1"} }, "cgroup_limits"},
		"short macaroon key":           {func(c *Config) { c.MacaroonAuth, c.MacaroonSecretKey = true, "short" }, "macaroons.secret_key"},
		"incomplete OIDC":              {func(c *Config) { c.OIDCAuth, c.OIDCIssuer = true, "https://issuer" }, "oidc needs"},
		"OIDC without tokens": {func(c *Config) {
			c.OIDCAuth, c.OIDCIssuer, c.OIDCClientID, c.OIDCClientSecret, c.OIDCRedirectURL = true, "https://issuer", "weed", "s", "https://weed/oidc_redirect"
		}, "oidc needs tokens.issuers"},
		"TPC without transfers": {func(c *Config) { c.TPC, c.TPCMaxTransfers = true, 0 }, "tpc.max_transfers"},
		"virtual files": {func(c *Config) {
			c.Yolo, c.YoloTPCHosts = true, []string{"eos.example.org", "*.example.net", "192.0.2.1"}
		}, ""},
		"a size without a unit":  {func(c *Config) { c.Yolo, c.YoloMaxSize = true, "1000" }, "yolo.max_size"},
		"too large a size":       {func(c *Config) { c.Yolo, c.YoloMaxSize = true, "101TB" }, "yolo.max_size must be from 1B to 100TB"},
		"no size":                {func(c *Config) { c.Yolo, c.YoloMaxSize = true, "0B" }, "yolo.max_size"},
		"no silence":             {func(c *Config) { c.Yolo, c.YoloMaxSilence = true, 0 }, "yolo.max_silence"},
		"no time":                {func(c *Config) { c.Yolo, c.YoloMaxTime = true, 0 }, "yolo.max_time"},
		"no virtual requests":    {func(c *Config) { c.Yolo, c.YoloMaxRequests = true, 0 }, "yolo.max_requests"},
		"a TPC host's port":      {func(c *Config) { c.Yolo, c.YoloTPCHosts = true, []string{"eos.example.org:443"} }, "yolo.tpc_hosts"},
		"a TPC host's URL":       {func(c *Config) { c.Yolo, c.YoloTPCHosts = true, []string{"https://eos.example.org"} }, "yolo.tpc_hosts"},
		"any TPC host":           {func(c *Config) { c.Yolo, c.YoloTPCHosts = true, []string{"*"} }, "yolo.tpc_hosts"},
		"virtual and real files": {func(c *Config) { c.Yolo, c.Directory = true, "/data" }, "either virtual files or a directory"},
		"virtual files, mounted": {func(c *Config) { c.Yolo, c.RequireMount = true, true }, "either virtual files or a directory"},
		"virtual files disabled": {func(c *Config) { c.YoloMaxSize = "" }, ""},
		"token CAs, no issuers":  {func(c *Config) { c.TokenCAPath = "ca.pem" }, "tokens.issuers"},
		"negative reload period": {func(c *Config) { c.ReloadInterval = -time.Second }, "server.reload_interval"},
		"log level":              {func(c *Config) { c.LogLevel = "DEBUG" }, ""},
		"unknown log level":      {func(c *Config) { c.LogLevel = "verbose" }, "server.log_level"},
		"offset log level":       {func(c *Config) { c.LogLevel = "info+2" }, "server.log_level"},
		"log format":             {func(c *Config) { c.LogFormat = "json" }, ""},
		"unknown log format":     {func(c *Config) { c.LogFormat = "logfmt" }, "server.log_format"},
	} {
		t.Run(name, func(t *testing.T) {
			c := Default()
			tc.mod(c)
			err := c.Validate()
			if tc.err == "" && err != nil || tc.err != "" && (err == nil || !strings.Contains(err.Error(), tc.err)) {
				t.Errorf("got %v, want %q", err, tc.err)
			}
		})
	}
}
