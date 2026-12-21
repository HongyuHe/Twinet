package deploy

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/HongyuHe/twinet/internal/model"
	"github.com/HongyuHe/twinet/internal/plan"
	rt "github.com/HongyuHe/twinet/internal/runtime"
)

// orderRuntime records every exec and file write, in order, as
// "<container>: <command>" or "<container>: copy <path>".
type orderRuntime struct {
	rt.Runtime
	events []string
	// rejectReset makes the address and route reset fail.
	rejectReset bool
}

func (*orderRuntime) Name() string { return "docker" }

func (r *orderRuntime) Exec(_ context.Context, container string, cmd rt.ExecCmd) (rt.ExecResult, error) {
	command := strings.Join(cmd.Cmd, " ")
	r.events = append(r.events, container+": "+command)
	if r.rejectReset && strings.Contains(command, "route flush") {
		return rt.ExecResult{ExitCode: 2, Stderr: "Failed to send flush request: Invalid argument"}, nil
	}
	return rt.ExecResult{}, nil
}

func (r *orderRuntime) CopyTo(_ context.Context, container, path string, _ int64, _ []byte) error {
	r.events = append(r.events, container+": copy "+path)
	return nil
}

func (r *orderRuntime) CopyFrom(context.Context, string, string) ([]byte, error) {
	return nil, errors.New("not found")
}

// index returns the position of the first event in container containing want.
func (r *orderRuntime) index(t *testing.T, container, want string) int {
	t.Helper()
	for i, event := range r.events {
		if strings.HasPrefix(event, container+": ") && strings.Contains(event, want) {
			return i
		}
	}
	t.Fatalf("no %q in %s; events:\n%s", want, container, strings.Join(r.events, "\n"))
	return -1
}

type orderRenderer struct{}

func (orderRenderer) Files(*model.Device) (map[string]FileSpec, error) {
	return map[string]FileSpec{"/etc/frr/frr.conf": {Content: []byte("platform\n"), Mode: 0o644}}, nil
}

func (orderRenderer) Commands(*model.Device) ([]Command, error) {
	return []Command{{Args: []string{"sh", "-c", "check-daemons"}, FRRControl: true}}, nil
}

func (orderRenderer) Ready(*model.Device, rt.Runtime) *plan.Waiter { return nil }

func solveToPlatformRouter(runtime *orderRuntime) (*Engine, *model.Device, desiredDeviceState, error) {
	engine := &Engine{
		Runtime: runtime, Renderer: orderRenderer{},
		ForceStudentReset: true, PreviousMode: "solve",
	}
	router := &model.Device{
		ID: "as3/ATL", Kind: model.KindRouter, Container: "atl",
		Ifaces: []*model.Iface{{Name: "port_BOS", Owner: model.OwnerStudent, Addr4: "3.0.0.1/30"}},
	}
	desired, err := engine.renderDesired(router)
	return engine, router, desired, err
}

// Leaving solve mode, FRR must be stopped before the reference routes are
// flushed (a running zebra reinstalls them, and the kernel refuses to flush
// its nexthop-object routes by device), and started again on the platform
// files before the commands that check its daemons.
func TestSolveToPlatformStopsFRRBeforeResettingRoutes(t *testing.T) {
	runtime := &orderRuntime{}
	engine, router, desired, err := solveToPlatformRouter(runtime)
	if err != nil {
		t.Fatal(err)
	}
	if err := engine.configureDesired(context.Background(), router, desired); err != nil {
		t.Fatal(err)
	}
	sidecar := FRRControlContainer(router)
	stop := runtime.index(t, sidecar, "frrinit.sh stop")
	reset := runtime.index(t, router.Container, "route flush dev port_BOS")
	copied := runtime.index(t, router.Container, "copy /etc/frr/frr.conf")
	restart := runtime.index(t, sidecar, "frrinit.sh restart")
	check := runtime.index(t, sidecar, "check-daemons")
	if stop >= reset || reset >= copied || copied >= restart || restart >= check {
		t.Fatalf("want stop < reset < copy < restart < check, got %d %d %d %d %d; events:\n%s",
			stop, reset, copied, restart, check, strings.Join(runtime.events, "\n"))
	}
	restarts := 0
	for _, event := range runtime.events {
		if strings.Contains(event, "frrinit.sh restart") {
			restarts++
		}
	}
	if restarts != 1 {
		t.Fatalf("FRR restarted %d times, want once; events:\n%s", restarts, strings.Join(runtime.events, "\n"))
	}
}

// A reset that fails after FRR was stopped must not leave the router without
// routing: FRR is started again and the reset's error is still returned.
func TestSolveToPlatformRestartsFRRWhenResetFails(t *testing.T) {
	runtime := &orderRuntime{rejectReset: true}
	engine, router, desired, err := solveToPlatformRouter(runtime)
	if err != nil {
		t.Fatal(err)
	}
	err = engine.configureDesired(context.Background(), router, desired)
	if err == nil || !strings.Contains(err.Error(), "reset reference address state") {
		t.Fatalf("failed reset was not reported: %v", err)
	}
	sidecar := FRRControlContainer(router)
	if stop, restart := runtime.index(t, sidecar, "frrinit.sh stop"),
		runtime.index(t, sidecar, "frrinit.sh restart"); stop > restart {
		t.Fatalf("FRR was not restarted after the failed reset; events:\n%s", strings.Join(runtime.events, "\n"))
	}
	for _, event := range runtime.events {
		if strings.Contains(event, "copy ") || strings.Contains(event, "check-daemons") {
			t.Fatalf("configuration continued after a failed reset; events:\n%s", strings.Join(runtime.events, "\n"))
		}
	}
}
