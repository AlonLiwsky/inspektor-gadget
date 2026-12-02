// Copyright 2026 The Inspektor Gadget authors
// SPDX-License-Identifier: Apache-2.0

//go:build enforce_exec_shared_qualification

package fullruntime

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/rlimit"
	"golang.org/x/sys/unix"

	"github.com/inspektor-gadget/inspektor-gadget/gadgets/enforce_exec/fullpolicy"
	"github.com/inspektor-gadget/inspektor-gadget/pkg/operators"
)

// sharedRestartServerScript is a long-lived task of the container: in
// round r it waits for the file go<r>, runs /bin/true ten times (ten forks
// and execs), writes how many succeeded to done<r>. Its wait is a builtin
// read on a FIFO, so it forks only in a round.
const sharedRestartServerScript = `d=$1; exec 3<>"$d/idle"; r=0
while :; do
	if [ -e "$d/go$r" ]; then
		n=0
		for i in 1 2 3 4 5 6 7 8 9 10; do /bin/true && n=$((n+1)); done
		echo "$n" > "$d/done$r"; r=$((r+1))
	fi
	read -t 0.2 -u 3 _
done`

// sharedRestartServer is one sharedRestartServerScript task.
type sharedRestartServer struct {
	dir   string
	round int
}

func newSharedRestartServer(t *testing.T, base, name string) *sharedRestartServer {
	t.Helper()
	dir := filepath.Join(base, name)
	if err := os.Mkdir(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := unix.Mkfifo(filepath.Join(dir, "idle"), 0o600); err != nil {
		t.Fatal(err)
	}
	return &sharedRestartServer{dir: dir}
}

// spawn starts the server from the init (a birth of the init's route).
func (s *sharedRestartServer) spawn(t *testing.T, ctx context.Context, init *sharedPipeInit, script string) {
	t.Helper()
	line := fmt.Sprintf("/bin/bash %s %s </dev/null >/dev/null 2>&1 &", script, s.dir)
	if out, code, err := init.run(ctx, line); err != nil || code != 0 {
		t.Fatalf("spawn %s: %q %d %v", s.dir, out, code, err)
	}
}

// do runs one round and returns how many of the ten /bin/true succeeded.
func (s *sharedRestartServer) do(t *testing.T) int {
	t.Helper()
	r := s.round
	s.round++
	if err := os.WriteFile(filepath.Join(s.dir, "go"+strconv.Itoa(r)), nil, 0o644); err != nil {
		t.Fatal(err)
	}
	done := filepath.Join(s.dir, "done"+strconv.Itoa(r))
	for deadline := time.Now().Add(20 * time.Second); ; time.Sleep(20 * time.Millisecond) {
		if raw, err := os.ReadFile(done); err == nil && strings.HasSuffix(string(raw), "\n") {
			n, err := strconv.Atoi(strings.TrimSpace(string(raw)))
			if err != nil {
				t.Fatalf("%s: %q", done, raw)
			}
			return n
		}
		if time.Now().After(deadline) {
			t.Fatalf("%s: no round %d result", s.dir, r)
		}
	}
}

// TestSharedNodeRestartLineageAttached (SUB-10297, investigation): ENTRY is
// inferred from a task without a TASK on an owned route. This shows what a
// node restart (the agent's restart: the in-kernel state dies with the
// collection and a new node starts with fresh maps) does to the tasks of a
// container that keeps running.
//
// Node 1 binds a cgroup (a bash command-pipe init), publishes and adopts
// the init; the init starts a long-lived server P (an owned birth). Node 1
// stops; while no node runs, the init starts a second server Q. Node 2
// starts, binds the same running init and publishes: its root-task adoption
// must adopt every task of the cgroup (init, P, Q). Then P and Q (tasks
// born before node 2) fork and exec: every fork and exec must succeed and
// count as an owned attempt, never ENTRY. A host task joining the cgroup is
// then ENTRY (control). Strict and Audit.
//
// Environment: as TestSharedNodeFailClosedHealthAttached (IG_SHARED_M4_OBJECT,
// IG_SHARED_M4_CGROUP_ROOT, IG_SHARED_M4_HANDLER_SYMBOL).
func TestSharedNodeRestartLineageAttached(t *testing.T) {
	object, root := os.Getenv("IG_SHARED_M4_OBJECT"), os.Getenv("IG_SHARED_M4_CGROUP_ROOT")
	if object == "" || root == "" {
		t.Skip("set IG_SHARED_M4_OBJECT and IG_SHARED_M4_CGROUP_ROOT on an isolated exact-kernel VM")
	}
	if os.Geteuid() != 0 || !strings.HasPrefix(filepath.Base(root), "ig15-g019-m4-") {
		t.Fatal("root and a dedicated ig15-g019-m4-* parent cgroup required")
	}
	if err := checkSharedInitNamespaces(); err != nil {
		t.Fatalf("design 13.8: %v", err)
	}
	if err := rlimit.RemoveMemlock(); err != nil {
		t.Fatal(err)
	}
	const interval = 200 * time.Millisecond
	configure := func(c *SharedNodeConfig) { c.FailClosedPollInterval = interval }
	health := func(t *testing.T, node *NodeEnforcer, label string) SharedFailClosedHealth {
		t.Helper()
		time.Sleep(2*interval + time.Second)
		h, err := node.FailClosedHealth()
		if err != nil {
			t.Fatalf("%s: FailClosedHealth: %v", label, err)
		}
		t.Logf("%s: state %v ENTRY %d attempts %v counters %v", label, h.State, h.Counters[FailClosedRateEntry], h.Attempts, h.Counters)
		return h
	}
	adopted := func(t *testing.T, gcVar func(string) *ebpf.Map, slot uint32) sharedProductAdoptState {
		t.Helper()
		raw, err := gcVar("opaque_real_adopt_state").LookupBytes(slot)
		if err != nil {
			t.Fatal(err)
		}
		st, err := decodeSharedProductAdoptState(raw)
		if err != nil {
			t.Fatal(err)
		}
		return st
	}
	for _, tc := range []struct {
		name  string
		mode  fullpolicy.Mode
		entry int // exit code of the control ENTRY exec
	}{{"strict", fullpolicy.Enforce, 126}, {"audit", fullpolicy.Audit, 0}} {
		t.Run(tc.name, func(t *testing.T) {
			env := &sharedM4Env{t: t, root: root}
			path := env.cgroup("restart-" + tc.name)
			base := t.TempDir()
			script := filepath.Join(base, "server.sh")
			if err := os.WriteFile(script, []byte(sharedRestartServerScript), 0o644); err != nil {
				t.Fatal(err)
			}
			p, q := newSharedRestartServer(t, base, "p"), newSharedRestartServer(t, base, "q")
			init := startSharedPipeInitShell(t, path, "ig15-g019-m4-restart-init", "/bin/bash")
			policy := func() SharedBindingPolicy {
				return SharedBindingPolicy{Source: sharedM4Policy("restart-"+tc.name, "1", tc.mode, fullpolicy.Deny), Container: "restart"}
			}

			// Node 1: adopt the init, start P, P forks and execs.
			node1, gc1, ctx1 := startSharedCandidateNode(t, object, "IG_SHARED_M4_HANDLER_SYMBOL", nil, configure)
			s1, err := node1.Bind(ctx1, SharedBindingConfig{CgroupID: init.ino, InitHostPID: uint32(init.cmd.Process.Pid), Acquire: init.acquire})
			if err != nil {
				t.Fatalf("node 1 Bind: %v", err)
			}
			if _, err := s1.Publish(ctx1, policy()); err != nil {
				t.Fatalf("node 1 publish (adoption): %v", err)
			}
			sharedM4RequireAdopted(t, gc1, s1.Inspect().RouteSlot)
			p.spawn(t, ctx1, init, script)
			if n := p.do(t); n != 10 {
				t.Fatalf("node 1: P ran %d of 10", n)
			}
			if h := health(t, node1, "node 1"); h.Counters[FailClosedRateEntry] != 0 {
				t.Fatalf("node 1: ENTRY %d, want 0 (P is an owned birth)", h.Counters[FailClosedRateEntry])
			}

			// Restart: node 1 stops (its maps die); Q is born with no node.
			if err := node1.StopNode(context.WithoutCancel(ctx1)); err != nil {
				t.Fatalf("node 1 StopNode: %v", err)
			}
			q.spawn(t, context.Background(), init, script)
			if n := p.do(t); n != 10 {
				t.Fatalf("no node: P ran %d of 10", n)
			}
			threads, err := os.ReadFile(filepath.Join(path, "cgroup.threads"))
			if err != nil {
				t.Fatal(err)
			}
			tasks := len(strings.Fields(string(threads)))

			// Node 2: bind the running init again; adoption takes the cgroup.
			node2, gc2, ctx2 := startSharedCandidateNode(t, object, "IG_SHARED_M4_HANDLER_SYMBOL", nil, configure)
			defer func() {
				if err := node2.StopNode(context.WithoutCancel(ctx2)); err != nil {
					t.Errorf("node 2 StopNode: %v", err)
				}
			}()
			mapOf := func(name string) *ebpf.Map {
				value, _ := gc2.GetVar(operators.MapPrefix + name)
				m, _ := value.(*ebpf.Map)
				if m == nil {
					t.Fatalf("map %s not published", name)
				}
				return m
			}
			s2, err := node2.Bind(ctx2, SharedBindingConfig{CgroupID: init.ino, InitHostPID: uint32(init.cmd.Process.Pid), Acquire: init.acquire})
			if err != nil {
				t.Fatalf("node 2 Bind: %v", err)
			}
			if _, err := s2.Publish(ctx2, policy()); err != nil {
				t.Fatalf("node 2 publish (adoption of the running cgroup): %v", err)
			}
			st := adopted(t, mapOf, s2.Inspect().RouteSlot)
			t.Logf("node 2 adoption: %d tasks in cgroup.threads; adopted %d iterated %d missed %d bad %d", tasks, st.Adopted, st.Iterated, st.Missed, st.Bad)
			if st.Adopting != 0 || st.Adopted != uint32(tasks) || st.Iterated != uint32(tasks) || st.Missed != 0 || st.Bad != 0 {
				t.Fatalf("node 2 adoption %+v: want every one of the %d tasks adopted", st, tasks)
			}
			var keys int
			var physical, locator uint64
			for it := mapOf("se_opaque_keys").Iterate(); it.Next(&physical, &locator); {
				keys++
			}
			t.Logf("node 2: %d TASK keys after adoption", keys)
			if keys != tasks {
				t.Fatalf("node 2: %d TASK keys, want one per task (%d)", keys, tasks)
			}
			before := health(t, node2, "node 2 after adoption")

			// P (born under node 1) and Q (born with no node) fork and exec.
			for _, srv := range []*sharedRestartServer{p, q, p, q} {
				if n := srv.do(t); n != 10 {
					t.Fatalf("node 2: %s ran %d of 10", filepath.Base(srv.dir), n)
				}
			}
			after := health(t, node2, "node 2 after P and Q")
			if d := after.Counters[FailClosedRateEntry] - before.Counters[FailClosedRateEntry]; d != 0 {
				t.Fatalf("node 2: ENTRY +%d from tasks born before the restart, want 0 (lost lineage)", d)
			}
			if d := after.Attempts[0] - before.Attempts[0]; d < 40 {
				t.Fatalf("node 2: %d owned birth attempts (opaque_real_attempts[0]), want >= 40", d)
			}

			// Control: a host task joining the cgroup is ENTRY.
			out, err := sharedM3Exec(path, "ig15-g019-m4-restart-entry", `echo $$ > "$1/cgroup.procs" || exit 99; exec /bin/true`)
			code := 0
			if err != nil {
				code = -1
				var exit *exec.ExitError
				if errors.As(err, &exit) {
					code = exit.ExitCode()
				}
			}
			if code != tc.entry {
				t.Fatalf("control ENTRY exec: exit %d (%q %v), want %d", code, out, err, tc.entry)
			}
			ctl := health(t, node2, "node 2 after the control")
			if d := ctl.Counters[FailClosedRateEntry] - after.Counters[FailClosedRateEntry]; d != 1 {
				t.Fatalf("control: ENTRY +%d, want 1", d)
			}
			t.Logf("RESTART-LINEAGE %s: %d tasks adopted by node 2, P and Q 40/40, ENTRY +0; control ENTRY +1", tc.name, st.Adopted)
		})
	}
}
