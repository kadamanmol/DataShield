package secrets

import (
	"path/filepath"
	"sort"
	"strings"
	"testing"
)

// TestDefaultSkipsPerOS checks the Linux and Windows default skip lists on any computer: the
// lists are chosen by Options.goos, and paths are this computer's.
func TestDefaultSkipsPerOS(t *testing.T) {
	secret := "DB_PASSWORD=" + newGen(11).s(alnum, 32) + "\n"
	cases := []struct {
		goos          string
		skipped, kept []string
		markers       []string // files that make a folder a browser profile
	}{
		{
			goos: "linux",
			skipped: []string{
				".cache/anything/conf.env",
				".local/share/Trash/files/old.env",
				"snap/firefox/common/conf.env",
				".var/app/org.example.App/data/conf.env",
				".local/share/flatpak/runtime/conf.env",
				".config/google-chrome/Default/Extensions/abc/1.0/conf.env",
				".mozilla/firefox/p.default/extensions/x/conf.env",
				"code/app/node_modules/x/conf.env",
				".npm/_cacache/conf.env",
				".codex/.tmp/x/conf.env",
			},
			kept: []string{
				".config/gh/conf.env",
				".local/share/keys/conf.env",
				"Library/Caches/x/conf.env", // a Mac folder name means nothing on Linux
				".config/google-chrome/Default/Local Extension Settings/abc/conf.env",
				"code/app/conf.env",
			},
			markers: []string{".config/google-chrome/Default/Preferences", ".mozilla/firefox/p.default/prefs.js"},
		},
		{
			goos: "windows",
			skipped: []string{
				"AppData/Local/Temp/x/conf.env",
				".cache/anything/conf.env",
				"AppData/Local/npm-cache/_cacache/conf.env",
				"AppData/Local/pip/Cache/x/conf.env",
				"AppData/Local/Programs/cursor/resources/conf.env",
				"AppData/Local/Google/Chrome/User Data/Default/Extensions/abc/conf.env",
				"AppData/Roaming/Mozilla/Firefox/Profiles/p.default/extensions/x/conf.env",
				"scoop/apps/x/conf.env",
				".nuget/packages/x/conf.env",
				"code/app/node_modules/x/conf.env",
			},
			kept: []string{
				"AppData/Roaming/Claude/conf.env",
				"AppData/Local/Temp.env/conf.env",
				"AppData/Local/Google/Chrome/User Data/Default/Local Extension Settings/abc/conf.env",
				"Documents/conf.env",
				"Library/Caches/x/conf.env",
			},
			markers: []string{
				"AppData/Local/Google/Chrome/User Data/Default/Preferences",
				"AppData/Roaming/Mozilla/Firefox/Profiles/p.default/prefs.js",
			},
		},
	}
	for _, tc := range cases {
		t.Run(tc.goos, func(t *testing.T) {
			home := t.TempDir()
			for _, rel := range append(append([]string{}, tc.skipped...), tc.kept...) {
				writeFile(t, filepath.Join(home, filepath.FromSlash(rel)), secret)
			}
			for _, m := range tc.markers {
				writeFile(t, filepath.Join(home, filepath.FromSlash(m)), "{}\n")
			}
			got := relPaths(home, scanDir(t, Options{goos: tc.goos, Home: home}, home))
			want := append([]string{}, tc.kept...)
			for i := range want {
				want[i] = filepath.FromSlash(want[i])
			}
			sort.Strings(want)
			if strings.Join(got, "\n") != strings.Join(want, "\n") {
				t.Errorf("found:\n%s\nwant:\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
			}
		})
	}
}

func TestWindowsSkipsIgnoreCase(t *testing.T) {
	s := newSkipper(Options{goos: "windows", Home: filepath.Join("h", "Dana")})
	if skip, _ := s.skip(filepath.Join("h", "Dana", "appdata", "local", "TEMP")); !skip {
		t.Error("Windows folder names must match without case")
	}
	u := newSkipper(Options{goos: "linux", Home: filepath.Join("h", "dana")})
	if skip, _ := u.skip(filepath.Join("h", "dana", ".CACHE")); skip {
		t.Error("Linux folder names are case sensitive")
	}
}
