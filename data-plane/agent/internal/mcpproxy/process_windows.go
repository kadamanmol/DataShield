//go:build windows

package mcpproxy

import (
	"os"
	"os/exec"
	"sync"
	"syscall"
	"time"
	"unsafe"
)

// Ctrl-C and Ctrl-Break arrive as os.Interrupt; closing the console, logging off and shutting
// down arrive as SIGTERM.
var forwardedSignals = []os.Signal{os.Interrupt, syscall.SIGTERM}

// killGrace is how long the server has to exit after Ctrl-Break before its tree is ended.
var killGrace = 5 * time.Second

// prepareCommand starts the server in its own process group, so Ctrl-Break can be sent to it
// (and its children) alone.
func prepareCommand(cmd *exec.Cmd) {
	if cmd.SysProcAttr == nil {
		cmd.SysProcAttr = &syscall.SysProcAttr{}
	}
	cmd.SysProcAttr.CreationFlags |= syscall.CREATE_NEW_PROCESS_GROUP
}

// kernel32 is one of the DLLs the standard library itself loads, so it comes from System32 only.
var (
	modkernel32                  = syscall.NewLazyDLL("kernel32.dll")
	procCreateJobObjectW         = modkernel32.NewProc("CreateJobObjectW")
	procSetInformationJobObject  = modkernel32.NewProc("SetInformationJobObject")
	procAssignProcessToJobObject = modkernel32.NewProc("AssignProcessToJobObject")
	procTerminateJobObject       = modkernel32.NewProc("TerminateJobObject")
	procGenerateConsoleCtrlEvent = modkernel32.NewProc("GenerateConsoleCtrlEvent")
)

const (
	jobObjectExtendedLimitInformation = 9      // JobObjectExtendedLimitInformation
	jobObjectLimitKillOnJobClose      = 0x2000 // JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
	processSetQuota                   = 0x0100 // PROCESS_SET_QUOTA
	processTerminate                  = 0x0001 // PROCESS_TERMINATE
	ctrlBreakEvent                    = 1      // CTRL_BREAK_EVENT
)

// jobExtendedLimit is JOBOBJECT_EXTENDED_LIMIT_INFORMATION.
type jobExtendedLimit struct {
	PerProcessUserTimeLimit int64
	PerJobUserTimeLimit     int64
	LimitFlags              uint32
	MinimumWorkingSetSize   uintptr
	MaximumWorkingSetSize   uintptr
	ActiveProcessLimit      uint32
	Affinity                uintptr
	PriorityClass           uint32
	SchedulingClass         uint32
	IoCounters              [6]uint64
	ProcessMemoryLimit      uintptr
	JobMemoryLimit          uintptr
	PeakProcessMemoryUsed   uintptr
	PeakJobMemoryUsed       uintptr
}

// childTree is the server and every process it starts: a job object that ends them all when it
// is closed, including when the proxy itself is killed (Windows closes its handles). A process
// the server started in the instant before it joined the job is not covered.
type childTree struct {
	cmd    *exec.Cmd
	job    syscall.Handle // 0 when no job could be made; then only the server itself is ended
	once   sync.Once      // the first signal starts the shutdown; later ones change nothing
	mu     sync.Mutex
	closed chan struct{}
}

func newChildTree(cmd *exec.Cmd) *childTree {
	t := &childTree{cmd: cmd, closed: make(chan struct{})}
	job, err := newKillOnCloseJob()
	if err != nil {
		return t
	}
	h, err := syscall.OpenProcess(processSetQuota|processTerminate, false, uint32(cmd.Process.Pid)) // #nosec G115 -- a process id fits
	if err != nil {
		_ = syscall.CloseHandle(job)
		return t
	}
	r, _, _ := procAssignProcessToJobObject.Call(uintptr(job), uintptr(h))
	_ = syscall.CloseHandle(h)
	if r == 0 {
		_ = syscall.CloseHandle(job)
		return t
	}
	t.job = job
	return t
}

func newKillOnCloseJob() (syscall.Handle, error) {
	r, _, e := procCreateJobObjectW.Call(0, 0)
	if r == 0 {
		return 0, e
	}
	job := syscall.Handle(r)
	var info jobExtendedLimit
	info.LimitFlags = jobObjectLimitKillOnJobClose
	ok, _, e := procSetInformationJobObject.Call(uintptr(job), jobObjectExtendedLimitInformation,
		uintptr(unsafe.Pointer(&info)), unsafe.Sizeof(info))
	if ok == 0 {
		_ = syscall.CloseHandle(job)
		return 0, e
	}
	return job, nil
}

// signal asks the server to stop with Ctrl-Break, and ends its tree if it is still running after
// killGrace (at once when Ctrl-Break can't be sent, for example without a console).
func (t *childTree) signal(os.Signal) {
	t.once.Do(func() {
		r, _, _ := procGenerateConsoleCtrlEvent.Call(ctrlBreakEvent, uintptr(t.cmd.Process.Pid))
		if r == 0 {
			t.kill()
			return
		}
		go func() {
			select {
			case <-t.closed:
			case <-time.After(killGrace):
				t.kill()
			}
		}()
	})
}

// kill ends the server and everything it started.
func (t *childTree) kill() {
	t.mu.Lock()
	defer t.mu.Unlock()
	select {
	case <-t.closed:
		return
	default:
	}
	if t.job != 0 {
		_, _, _ = procTerminateJobObject.Call(uintptr(t.job), 1)
		return
	}
	_ = t.cmd.Process.Kill()
}

// close runs when the server has exited: anything it left running is ended with the job.
func (t *childTree) close() {
	t.mu.Lock()
	defer t.mu.Unlock()
	select {
	case <-t.closed:
		return
	default:
	}
	close(t.closed)
	if t.job != 0 {
		_ = syscall.CloseHandle(t.job) // kill-on-close ends the rest of the tree
		t.job = 0
	}
}
