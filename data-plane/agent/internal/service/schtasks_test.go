package service

import (
	"bytes"
	"os"
	"strings"
	"testing"
	"unicode/utf16"
)

func TestTaskXMLGolden(t *testing.T) {
	golden(t, "task.xml", TaskXML(`C:\Program Files\DataShield Agent\datashield-agent.exe`, `LAPTOP\ana`))
}

func TestTaskXMLRunsAsTheUserWithLeastPrivilege(t *testing.T) {
	x := string(TaskXML(`C:\A & B\datashield-agent.exe`, `LAPTOP\ana`))
	for _, want := range []string{"<LogonTrigger>", "<UserId>LAPTOP\\ana</UserId>", "<RunLevel>LeastPrivilege</RunLevel>",
		"<LogonType>InteractiveToken</LogonType>", "<Arguments>run</Arguments>", `C:\A &amp; B\`} {
		if !strings.Contains(x, want) {
			t.Errorf("missing %s", want)
		}
	}
	for _, bad := range []string{"HighestAvailable", "S-1-5-18", "SYSTEM"} {
		if strings.Contains(x, bad) {
			t.Errorf("has %s", bad)
		}
	}
	if err := xmlWellFormed([]byte(strings.Replace(x, `encoding="UTF-16"`, `encoding="UTF-8"`, 1))); err != nil {
		t.Fatal(err)
	}
	if got := taskCommand(x); got != `C:\A & B\datashield-agent.exe` {
		t.Fatalf("read back %q", got)
	}
}

func TestEncodeUTF16(t *testing.T) {
	b := EncodeUTF16([]byte("a\nü\r\n"))
	if b[0] != 0xFF || b[1] != 0xFE {
		t.Fatal("no BOM")
	}
	u := make([]uint16, (len(b)-2)/2)
	for i := range u {
		u[i] = uint16(b[2+2*i]) | uint16(b[3+2*i])<<8
	}
	if got := string(utf16.Decode(u)); got != "a\r\nü\r\n" {
		t.Fatalf("%q", got)
	}
	if got := decodeMaybeUTF16(b); got != "a\r\nü\r\n" {
		t.Fatalf("%q", got)
	}
	if got := decodeMaybeUTF16([]byte("plain")); got != "plain" {
		t.Fatal(got)
	}
}

func TestSchtasksInstall(t *testing.T) {
	r := (&stubRunner{}).on("schtasks /End", reply{out: "ERROR: The system cannot find the file specified.", code: 1})
	var file []byte
	r.onCall = func(args []string) {
		for i, a := range args {
			if a == "/XML" && args[1] == "/Create" {
				file, _ = os.ReadFile(args[i+1]) // read while it exists
			}
		}
	}
	env, bin := testEnv(t, "windows", r)
	if err := mustNew(t, env).Install(bin, Options{}); err != nil {
		t.Fatal(err)
	}
	if len(r.calls) != 3 || r.calls[0] != "schtasks /End /TN DataShield Agent" ||
		!strings.HasPrefix(r.calls[1], "schtasks /Create /TN DataShield Agent /XML ") || !strings.HasSuffix(r.calls[1], " /F") ||
		r.calls[2] != "schtasks /Run /TN DataShield Agent" {
		t.Fatalf("calls:\n%s", strings.Join(r.calls, "\n"))
	}
	if !bytes.Equal(file, EncodeUTF16(TaskXML(bin, `LAPTOP\ana`))) {
		t.Fatal("task file content")
	}
	xmlPath := strings.TrimSuffix(strings.TrimPrefix(r.calls[1], "schtasks /Create /TN DataShield Agent /XML "), " /F")
	if _, err := os.Stat(xmlPath); !os.IsNotExist(err) {
		t.Fatal("the task file was left behind")
	}
}

func TestSchtasksInstallErrors(t *testing.T) {
	r := (&stubRunner{}).on("schtasks /Create", reply{out: "ERROR: Access is denied.", code: 1})
	env, bin := testEnv(t, "windows", r)
	if err := mustNew(t, env).Install(bin, Options{}); err == nil || !strings.Contains(err.Error(), "Access is denied") {
		t.Fatalf("error %v", err)
	}
	if len(r.calls) != 2 {
		t.Fatalf("must not start a task that was not made: %v", r.calls)
	}
	env.User = ""
	if err := mustNew(t, env).Install(bin, Options{}); err == nil {
		t.Fatal("no user must be refused")
	}
}

func TestSchtasksDryRun(t *testing.T) {
	r := &stubRunner{}
	env, bin := testEnv(t, "windows", r)
	var out bytes.Buffer
	if err := mustNew(t, env).Install(bin, Options{DryRun: true, Out: &out}); err != nil {
		t.Fatal(err)
	}
	if len(r.calls) != 0 || !strings.Contains(out.String(), "<LogonTrigger>") {
		t.Fatalf("%v\n%s", r.calls, out.String())
	}
}

func TestSchtasksStatus(t *testing.T) {
	r := (&stubRunner{}).on("schtasks /Query", reply{out: "ERROR: The system cannot find the file specified.", code: 1})
	env, _ := testEnv(t, "windows", r)
	s := mustNew(t, env)
	st, err := s.Status()
	if err != nil || st.Installed || st.Running || st.Detail != "not registered" {
		t.Fatalf("%+v %v", st, err)
	}
	r.rules = nil
	exe := `C:\Program Files\DataShield Agent\datashield-agent.exe`
	r.on("schtasks /Query /TN DataShield Agent /XML", reply{out: string(EncodeUTF16(TaskXML(exe, `LAPTOP\ana`)))})
	r.on("schtasks /Query /TN DataShield Agent /FO CSV", reply{out: "\"\\DataShield Agent\",\"N/A\",\"Running\"\r\n"})
	st, err = s.Status()
	if err != nil || !st.Installed || !st.Loaded || !st.Running || st.Binary != exe || st.Detail != "Running" {
		t.Fatalf("%+v %v", st, err)
	}
	// Output that came through as plain text reads the same.
	r.rules = nil
	r.on("schtasks /Query /TN DataShield Agent /XML", reply{out: string(TaskXML(exe, `LAPTOP\ana`))})
	r.on("schtasks /Query /TN DataShield Agent /FO CSV", reply{out: "\"\\DataShield Agent\",\"N/A\",\"Ready\"\r\n"})
	st, err = s.Status()
	if err != nil || st.Running || st.Binary != exe || st.Detail != "Ready" {
		t.Fatalf("%+v %v", st, err)
	}
}

func TestSchtasksUninstall(t *testing.T) {
	r := (&stubRunner{}).on("schtasks /Query", reply{code: 1})
	env, _ := testEnv(t, "windows", r)
	s := mustNew(t, env)
	if err := s.Uninstall(); err != nil || len(r.calls) != 1 {
		t.Fatalf("%v %v", err, r.calls)
	}
	r.rules, r.calls = nil, nil
	if err := s.Uninstall(); err != nil {
		t.Fatal(err)
	}
	want := "schtasks /Query /TN DataShield Agent\nschtasks /End /TN DataShield Agent\nschtasks /Delete /TN DataShield Agent /F"
	if strings.Join(r.calls, "\n") != want {
		t.Fatal(r.calls)
	}
}
