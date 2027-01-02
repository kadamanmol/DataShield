package discovery

import (
	"encoding/json"
	"testing"
)

// TestDockerMountReadOnly checks that a read-only docker bind mount is reported read-only (not
// writable), including a bare readonly/ro option written with surrounding whitespace, across the
// --mount and -v forms.
func TestDockerMountReadOnly(t *testing.T) {
	unixOS(t, "darwin")
	d := &discoverer{home: "/Users/u"}
	src := serverSource{file: "cfg"}
	cases := []struct {
		name      string
		args      string
		wantWrite bool
	}{
		{"mount bare readonly", `["run","--mount","type=bind,src=/data,dst=/d,readonly","img"]`, false},
		{"mount bare ro", `["run","--mount","type=bind,src=/data,dst=/d,ro","img"]`, false},
		{"mount readonly with surrounding spaces", `["run","--mount","type=bind,src=/data,dst=/d, readonly ","img"]`, false},
		{"mount readonly=true", `["run","--mount","type=bind,src=/data,dst=/d,readonly=true","img"]`, false},
		{"mount readonly=false stays writable", `["run","--mount","type=bind,src=/data,dst=/d,readonly=false","img"]`, true},
		{"mount no option is writable", `["run","--mount","type=bind,src=/data,dst=/d","img"]`, true},
		{"volume :ro", `["run","-v","/data:/d:ro","img"]`, false},
		{"volume :readonly", `["run","-v","/data:/d:readonly","img"]`, false},
		{"volume no option is writable", `["run","-v","/data:/d","img"]`, true},
	}
	for _, c := range cases {
		s, ok := d.buildServer(c.name, rawServer{Command: "docker", Args: json.RawMessage(c.args)}, src)
		if !ok {
			t.Errorf("%s: skipped", c.name)
			continue
		}
		if len(s.Reaches) != 1 {
			t.Errorf("%s: got %d reaches, want 1", c.name, len(s.Reaches))
			continue
		}
		if s.Reaches[0].Write != c.wantWrite {
			t.Errorf("%s: write = %v, want %v", c.name, s.Reaches[0].Write, c.wantWrite)
		}
	}
}
