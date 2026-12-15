//go:build windows

// Package winsvc runs the agent as a Windows service (service control dispatcher) using only
// the standard library: the service stops on SERVICE_CONTROL_STOP / SHUTDOWN, nothing else is accepted.
package winsvc

import (
	"context"
	"sync"
	"syscall"
	"unsafe"
)

var (
	advapi32                          = syscall.NewLazyDLL("advapi32.dll")
	procStartServiceCtrlDispatcherW   = advapi32.NewProc("StartServiceCtrlDispatcherW")
	procRegisterServiceCtrlHandlerExW = advapi32.NewProc("RegisterServiceCtrlHandlerExW")
	procSetServiceStatus              = advapi32.NewProc("SetServiceStatus")
)

const (
	serviceWin32OwnProcess = 0x10
	stateStopped           = 1
	stateStartPending      = 2
	stateStopPending       = 3
	stateRunning           = 4
	acceptStop             = 0x1
	acceptShutdown         = 0x4
	controlStop            = 1
	controlInterrogate     = 4
	controlShutdown        = 5
	errCallNotImplemented  = 120
	errServiceSpecific     = 1066
)

type serviceStatus struct {
	ServiceType, CurrentState, ControlsAccepted, Win32ExitCode, ServiceSpecificExitCode, CheckPoint, WaitHint uint32
}

type tableEntry struct {
	Name *uint16
	Proc uintptr
}

var (
	mu       sync.Mutex
	handle   uintptr
	status   serviceStatus
	cancel   context.CancelFunc
	runFunc  func(context.Context) error
	runError error
	// callbacks are created once (Windows limits the number of callbacks a process can create)
	ctrlCallback = syscall.NewCallback(ctrlHandler)
)

func setState(state, exitCode uint32) {
	mu.Lock()
	defer mu.Unlock()
	status.ServiceType = serviceWin32OwnProcess
	status.CurrentState = state
	status.ControlsAccepted = 0
	if state == stateRunning {
		status.ControlsAccepted = acceptStop | acceptShutdown
	}
	status.Win32ExitCode, status.ServiceSpecificExitCode = 0, 0
	if exitCode != 0 {
		status.Win32ExitCode, status.ServiceSpecificExitCode = errServiceSpecific, exitCode
	}
	if state == stateStartPending || state == stateStopPending {
		status.CheckPoint++
		status.WaitHint = 30000
	} else {
		status.CheckPoint, status.WaitHint = 0, 0
	}
	if handle != 0 {
		procSetServiceStatus.Call(handle, uintptr(unsafe.Pointer(&status)))
	}
}

func ctrlHandler(ctrl, _, _, _ uintptr) uintptr {
	switch uint32(ctrl) {
	case controlStop, controlShutdown:
		setState(stateStopPending, 0)
		mu.Lock()
		c := cancel
		mu.Unlock()
		if c != nil {
			c()
		}
		return 0
	case controlInterrogate:
		setState(status.CurrentState, 0)
		return 0
	}
	return errCallNotImplemented
}

func serviceMain(_ uintptr, argv **uint16) uintptr {
	h, _, _ := procRegisterServiceCtrlHandlerExW.Call(uintptr(unsafe.Pointer(*argv)), ctrlCallback, 0)
	mu.Lock()
	handle = h
	ctx, c := context.WithCancel(context.Background())
	cancel = c
	mu.Unlock()
	setState(stateStartPending, 0)
	done := make(chan error, 1)
	go func() { done <- runFunc(ctx) }()
	setState(stateRunning, 0)
	runError = <-done
	c()
	code := uint32(0)
	if runError != nil {
		code = 1
	}
	setState(stateStopped, code)
	return 0
}

// Run starts the service control dispatcher and blocks until the service stops.
// It must be called by a process started by the service control manager.
func Run(name string, run func(ctx context.Context) error) error {
	runFunc = run
	n, err := syscall.UTF16PtrFromString(name)
	if err != nil {
		return err
	}
	table := []tableEntry{{Name: n, Proc: syscall.NewCallback(serviceMain)}, {}}
	r, _, e := procStartServiceCtrlDispatcherW.Call(uintptr(unsafe.Pointer(&table[0])))
	if r == 0 {
		return e
	}
	return runError
}
