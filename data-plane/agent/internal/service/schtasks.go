package service

import (
	"bytes"
	"encoding/csv"
	"encoding/xml"
	"errors"
	"fmt"
	"os"
	"strings"
	"unicode/utf16"
)

// Schtasks is the Windows per-user Scheduled Task.
type Schtasks struct{ Env Env }

// TaskXML is the task definition: start `binary run` when user logs on, as that user, with
// the least privileges (never elevated, never SYSTEM), restart after a failure, no time limit,
// one copy at a time. It is text; EncodeUTF16 makes the file schtasks reads.
func TaskXML(binary, user string) []byte {
	return []byte(`<?xml version="1.0" encoding="UTF-16"?>
<Task version="1.2" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
  <RegistrationInfo>
    <Description>DataShield device agent for this user. Written by "datashield-agent service install"; remove it with "datashield-agent service uninstall".</Description>
    <URI>\` + xmlText(TaskName) + `</URI>
  </RegistrationInfo>
  <Triggers>
    <LogonTrigger>
      <Enabled>true</Enabled>
      <UserId>` + xmlText(user) + `</UserId>
    </LogonTrigger>
  </Triggers>
  <Principals>
    <Principal id="Author">
      <UserId>` + xmlText(user) + `</UserId>
      <LogonType>InteractiveToken</LogonType>
      <RunLevel>LeastPrivilege</RunLevel>
    </Principal>
  </Principals>
  <Settings>
    <MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy>
    <DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>
    <StopIfGoingOnBatteries>false</StopIfGoingOnBatteries>
    <AllowHardTerminate>true</AllowHardTerminate>
    <StartWhenAvailable>true</StartWhenAvailable>
    <RunOnlyIfNetworkAvailable>false</RunOnlyIfNetworkAvailable>
    <IdleSettings>
      <StopOnIdleEnd>false</StopOnIdleEnd>
      <RestartOnIdle>false</RestartOnIdle>
    </IdleSettings>
    <AllowStartOnDemand>true</AllowStartOnDemand>
    <Enabled>true</Enabled>
    <Hidden>false</Hidden>
    <RunOnlyIfIdle>false</RunOnlyIfIdle>
    <ExecutionTimeLimit>PT0S</ExecutionTimeLimit>
    <Priority>7</Priority>
    <RestartOnFailure>
      <Interval>PT1M</Interval>
      <Count>999</Count>
    </RestartOnFailure>
  </Settings>
  <Actions Context="Author">
    <Exec>
      <Command>` + xmlText(binary) + `</Command>
      <Arguments>run</Arguments>
    </Exec>
  </Actions>
</Task>
`)
}

// EncodeUTF16 is text as UTF-16 little-endian with a byte order mark and Windows line ends,
// the form schtasks /XML expects.
func EncodeUTF16(text []byte) []byte {
	s := strings.ReplaceAll(strings.ReplaceAll(string(text), "\r\n", "\n"), "\n", "\r\n")
	units := utf16.Encode([]rune(s))
	out := make([]byte, 2, 2+2*len(units))
	out[0], out[1] = 0xFF, 0xFE
	for _, u := range units {
		out = append(out, byte(u), byte(u>>8))
	}
	return out
}

// decodeMaybeUTF16 reads schtasks output, which can be UTF-16 (with a BOM) or 8-bit text.
func decodeMaybeUTF16(b []byte) string {
	if len(b) >= 2 && b[0] == 0xFF && b[1] == 0xFE {
		b = b[2:]
		u := make([]uint16, len(b)/2)
		for i := range u {
			u[i] = uint16(b[2*i]) | uint16(b[2*i+1])<<8
		}
		return string(utf16.Decode(u))
	}
	return string(b)
}

// Install registers the task (replacing an earlier one) and starts it now.
func (s *Schtasks) Install(binary string, opts Options) error {
	if err := checkInstall(s.Env, binary); err != nil {
		return err
	}
	if s.Env.User == "" {
		return errors.New("could not tell which Windows user this is")
	}
	text := TaskXML(binary, s.Env.User)
	end := []string{"schtasks", "/End", "/TN", TaskName}
	run1 := []string{"schtasks", "/Run", "/TN", TaskName}
	if opts.DryRun {
		create := []string{"schtasks", "/Create", "/TN", TaskName, "/XML", "<this XML as a UTF-16 file>", "/F"}
		printDryRun(opts.Out, "", text, [][]string{end, create, run1})
		return nil
	}
	f, err := os.CreateTemp("", "datashield-task-*.xml")
	if err != nil {
		return err
	}
	name := f.Name()
	defer os.Remove(name) // #nosec G104 -- best effort; the file holds only the task definition
	if _, err := f.Write(EncodeUTF16(text)); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	// Stop an earlier copy (it may run another binary); "not running" is fine.
	if _, _, err := s.Env.Runner.Run(end[0], end[1:]...); err != nil {
		return fmt.Errorf("schtasks: %w", err)
	}
	if _, err := run(s.Env.Runner, "schtasks", "/Create", "/TN", TaskName, "/XML", name, "/F"); err != nil {
		return err
	}
	_, err = run(s.Env.Runner, run1[0], run1[1:]...)
	return err
}

// Uninstall stops and deletes the task.
func (s *Schtasks) Uninstall() error {
	_, code, err := s.Env.Runner.Run("schtasks", "/Query", "/TN", TaskName)
	if err != nil {
		return fmt.Errorf("schtasks: %w", err)
	}
	if code != 0 {
		return nil // no such task
	}
	_, _, _ = s.Env.Runner.Run("schtasks", "/End", "/TN", TaskName)
	_, err = run(s.Env.Runner, "schtasks", "/Delete", "/TN", TaskName, "/F")
	return err
}

// Status reads the task's definition and its state. The state word is Windows' own and may be
// in the system's language; "Running" means running.
func (s *Schtasks) Status() (State, error) {
	st := State{Kind: "Scheduled Task", Name: TaskName,
		Logs: "not kept (the Scheduled Task does not save the agent's output)"}
	out, code, err := s.Env.Runner.Run("schtasks", "/Query", "/TN", TaskName, "/XML")
	if err != nil {
		return st, fmt.Errorf("schtasks: %w", err)
	}
	if code != 0 {
		st.Detail = "not registered"
		return st, nil
	}
	st.Installed, st.Loaded = true, true
	st.Binary = taskCommand(decodeMaybeUTF16(out))
	out, code, err = s.Env.Runner.Run("schtasks", "/Query", "/TN", TaskName, "/FO", "CSV", "/NH")
	if err != nil {
		return st, fmt.Errorf("schtasks: %w", err)
	}
	if code != 0 {
		return st, cmdError("schtasks /Query", out, code)
	}
	rec, err := csv.NewReader(strings.NewReader(strings.TrimSpace(decodeMaybeUTF16(out)))).Read()
	if err == nil && len(rec) >= 3 {
		st.Detail = strings.TrimSpace(rec[2])
		st.Running = strings.EqualFold(st.Detail, "Running")
	}
	return st, nil
}

// taskCommand is the Exec Command of a task definition, or "".
func taskCommand(def string) string {
	// Drop the declaration: it names UTF-16, but the text is already decoded.
	if strings.HasPrefix(def, "<?xml") {
		if i := strings.Index(def, "?>"); i >= 0 {
			def = def[i+2:]
		}
	}
	var t struct {
		Actions struct {
			Exec []struct {
				Command string `xml:"Command"`
			} `xml:"Exec"`
		} `xml:"Actions"`
	}
	if err := xml.NewDecoder(bytes.NewReader([]byte(strings.TrimPrefix(def, "\ufeff")))).Decode(&t); err != nil || len(t.Actions.Exec) == 0 {
		return ""
	}
	return strings.TrimSpace(t.Actions.Exec[0].Command)
}
