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
	n, ok := s.within(t, 20*time.Second)
	if !ok {
		t.Fatalf("%s: no round %d result", s.dir, s.round-1)
	}
	return n
}

// within starts one round and waits at most d for its result (ok false:
// no result yet).
func (s *sharedRestartServer) within(t *testing.T, d time.Duration) (int, bool) {
	t.Helper()
	r := s.round
	s.round++
	if err := os.WriteFile(filepath.Join(s.dir, "go"+strconv.Itoa(r)), nil, 0o644); err != nil {
		t.Fatal(err)
	}
	done := filepath.Join(s.dir, "done"+strconv.Itoa(r))
	for deadline := time.Now().Add(d); ; time.Sleep(20 * time.Millisecond) {
		if raw, err := os.ReadFile(done); err == nil && strings.HasSuffix(string(raw), "\n") {
			n, err := strconv.Atoi(strings.TrimSpace(string(raw)))
			if err != nil {
				t.Fatalf("%s: %q", done, raw)
			}
			return n, true
		}
		if time.Now().After(deadline) {
			return 0, false
		}
	}
}

// sharedRestartTaskStates is "pid comm state wchan" of every task in path.
func sharedRestartTaskStates(t *testing.T, path string) []string {
	t.Helper()
	var out []string
	for _, pid := range sharedM4Procs(t, path) {
		comm, _ := os.ReadFile(fmt.Sprintf("/proc/%d/comm", pid))
		stat, _ := os.ReadFile(fmt.Sprintf("/proc/%d/stat", pid))
		wchan, _ := os.ReadFile(fmt.Sprintf("/proc/%d/wchan", pid))
		state := "?"
		if i := strings.LastIndexByte(string(stat), ')'); i > 0 && i+2 < len(stat) {
			state = string(stat[i+2])
		}
		out = append(out, fmt.Sprintf("%d %s %s %s", pid, strings.TrimSpace(string(comm)), state, wchan))
	}
	return out
}

// TestSharedNodeRestartLineageAttached (SUB-10297, investigation): ENTRY is
// inferred from a task without a TASK on an OWNED route. This shows what a
// node restart does to the tasks of a container that keeps running: node 1
// stops (its maps, so every TASK, die with it) and node 2 starts with fresh
// maps, binds the same running init and publishes again.
//
//   - init-only: the cgroup holds only the init process. Node 2's root-task
//     adoption adopts every task of the cgroup (each gets a TASK), and the
//     init's later forks and execs are owned attempts, never ENTRY. A host
//     task that joins the cgroup is ENTRY (control).
//   - children: the init started a long-lived child P under node 1, and a
//     second one, Q, while no node ran. Node 2's adoption is refused
//     (AdoptionIdentity: every task of the cgroup must be a thread of the
//     init), so the route never becomes OWNED and no task of the cgroup can
//     count as ENTRY: the forks and execs of P and Q add no ENTRY (Strict:
//     the route stays latched; Audit: it is withdrawn).
//
// So no managed task reaches an OWNED route without its TASK. Strict and
// Audit. Environment: as TestSharedNodeFailClosedHealthAttached
// (IG_SHARED_M4_OBJECT, IG_SHARED_M4_CGROUP_ROOT).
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
	const ten = "for i in 1 2 3 4 5 6 7 8 9 10; do /bin/true || exit 1; done"
	configure := func(c *SharedNodeConfig) { c.FailClosedPollInterval = interval }
	health := func(t *testing.T, node *NodeEnforcer, label string) SharedFailClosedHealth {
		t.Helper()
		time.Sleep(2*interval + time.Second)
		// A Degraded or NotReady report still carries the counters.
		h, err := node.FailClosedHealth()
		if err != nil && !errors.Is(err, ErrSharedFailClosedDegraded) && !errors.Is(err, ErrSharedFailClosedNotReady) {
			t.Fatalf("%s: FailClosedHealth: %v", label, err)
		}
		t.Logf("%s: state %v ENTRY %d ADMISSION %d attempts %v counters %v (%v)", label, h.State, h.Counters[FailClosedRateEntry], h.Counters[FailClosedRateAdmission], h.Attempts, h.Counters, err)
		return h
	}
	for _, tc := range []struct {
		mode     fullpolicy.Mode
		children bool
	}{{fullpolicy.Enforce, false}, {fullpolicy.Audit, false}, {fullpolicy.Enforce, true}, {fullpolicy.Audit, true}} {
		name := map[fullpolicy.Mode]string{fullpolicy.Enforce: "strict", fullpolicy.Audit: "audit"}[tc.mode]
		shape := map[bool]string{false: "init-only", true: "children"}[tc.children]
		t.Run(name+"/"+shape, func(t *testing.T) {
			env := &sharedM4Env{t: t, root: root}
			path := env.cgroup("restart-" + name + "-" + shape)
			base := t.TempDir()
			script := filepath.Join(base, "server.sh")
			if err := os.WriteFile(script, []byte(sharedRestartServerScript), 0o644); err != nil {
				t.Fatal(err)
			}
			p, q := newSharedRestartServer(t, base, "p"), newSharedRestartServer(t, base, "q")
			init := startSharedPipeInitShell(t, path, "ig15-g019-m4-restart-init", "/bin/bash")
			policy := SharedBindingPolicy{Source: sharedM4Policy("restart-"+name, "1", tc.mode, fullpolicy.Deny), Container: "restart"}
			bind := func(node *NodeEnforcer, ctx context.Context) *BindingSession {
				s, err := node.Bind(ctx, SharedBindingConfig{CgroupID: init.ino, InitHostPID: uint32(init.cmd.Process.Pid), Acquire: init.acquire})
				if err != nil {
					t.Fatalf("Bind: %v", err)
				}
				return s
			}

			// Node 1: adopt the init; its births are owned.
			node1, gc1, ctx1 := startSharedCandidateNode(t, object, "IG_SHARED_M4_HANDLER_SYMBOL", nil, configure)
			s1 := bind(node1, ctx1)
			if _, err := s1.Publish(ctx1, policy); err != nil {
				t.Fatalf("node 1 publish (adoption): %v", err)
			}
			sharedM4RequireAdopted(t, gc1, s1.Inspect().RouteSlot)
			if out, code, err := init.run(ctx1, ten); err != nil || code != 0 {
				t.Fatalf("node 1: init births %q %d %v", out, code, err)
			}
			if tc.children {
				p.spawn(t, ctx1, init, script)
				if n := p.do(t); n != 10 {
					t.Fatalf("node 1: P ran %d of 10", n)
				}
			}
			if h := health(t, node1, "node 1"); h.Counters[FailClosedRateEntry] != 0 {
				t.Fatalf("node 1: ENTRY %d, want 0", h.Counters[FailClosedRateEntry])
			}

			// Restart: node 1 stops and its maps die. Q is born with no node.
			if err := node1.StopNode(context.WithoutCancel(ctx1)); err != nil {
				t.Fatalf("node 1 StopNode: %v", err)
			}
			if tc.children {
				q.spawn(t, context.Background(), init, script)
			}
			threads, err := os.ReadFile(filepath.Join(path, "cgroup.threads"))
			if err != nil {
				t.Fatal(err)
			}
			tasks := len(strings.Fields(string(threads)))

			// Node 2: bind the running init again and publish.
			node2, gc2, ctx2 := startSharedCandidateNode(t, object, "IG_SHARED_M4_HANDLER_SYMBOL", nil, configure)
			defer func() {
				if err := node2.StopNode(context.WithoutCancel(ctx2)); err != nil {
					t.Errorf("node 2 StopNode: %v", err)
				}
			}()
			// Empty the cgroup before node 2 stops (a latched Strict route
			// is held until its cgroup is empty).
			defer func() { init.stop(); sharedM4KillCgroup(path); env.waitEmpty(path) }()
			s2 := bind(node2, ctx2)
			_, err = s2.Publish(ctx2, policy)
			if tc.children {
				var refused *ErrSharedAdoptionRefused
				if !errors.As(err, &refused) || refused.Reason != AdoptionRefusedIdentity || refused.Audit != (tc.mode == fullpolicy.Audit) {
					t.Fatalf("node 2 publish with %d tasks (init, P, Q): %v, want an %s AdoptionIdentity refusal", tasks, err, name)
				}
				t.Logf("node 2: adoption of the running cgroup (%d tasks: init, P, Q) refused: %v", tasks, err)
				before := health(t, node2, "node 2 after the refused adoption")
				// Strict: the latched route may hold P's and Q's forks, so the
				// rounds are not waited for past 10 s.
				pn, pok := p.within(t, 10*time.Second)
				qn, qok := q.within(t, 10*time.Second)
				t.Logf("node 2: P round done %v (%d of 10), Q round done %v (%d of 10); tasks: %q", pok, pn, qok, qn, sharedRestartTaskStates(t, path))
				after := health(t, node2, "node 2 after P and Q")
				if d := after.Counters[FailClosedRateEntry] - before.Counters[FailClosedRateEntry]; d != 0 {
					t.Fatalf("node 2: ENTRY +%d from tasks of a refused adoption, want 0", d)
				}
				admission := after.Counters[FailClosedRateAdmission] - before.Counters[FailClosedRateAdmission]
				if (tc.mode == fullpolicy.Enforce) != (admission > 0) {
					t.Fatalf("node 2: ADMISSION +%d (want > 0 only under Strict: its latched route faults the forks of P and Q)", admission)
				}
				t.Logf("RESTART-LINEAGE %s/%s: adoption refused (AdoptionIdentity), ENTRY +0, ADMISSION +%d, state %v", name, shape, admission, after.State)
				return
			}
			if err != nil {
				t.Fatalf("node 2 publish (adoption of the running init): %v", err)
			}
			value, _ := gc2.GetVar(operators.MapPrefix + "se_opaque_keys")
			keysMap, _ := value.(*ebpf.Map)
			if keysMap == nil {
				t.Fatal("se_opaque_keys not published")
			}
			sharedM4RequireAdopted(t, gc2, s2.Inspect().RouteSlot)
			var keys int
			var physical, locator uint64
			for it := keysMap.Iterate(); it.Next(&physical, &locator); {
				keys++
			}
			if keys != tasks {
				t.Fatalf("node 2: %d TASK keys, want one per task of the cgroup (%d)", keys, tasks)
			}
			before := health(t, node2, "node 2 after adoption")
			if out, code, err := init.run(ctx2, ten); err != nil || code != 0 {
				t.Fatalf("node 2: init births %q %d %v", out, code, err)
			}
			after := health(t, node2, "node 2 after the init's births")
			if d := after.Counters[FailClosedRateEntry] - before.Counters[FailClosedRateEntry]; d != 0 {
				t.Fatalf("node 2: ENTRY +%d from the re-adopted init, want 0 (lost lineage)", d)
			}
			if d := after.Attempts[0] - before.Attempts[0]; d < 11 {
				t.Fatalf("node 2: %d owned birth attempts (opaque_real_attempts[0]), want >= 11", d)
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
			if want := map[fullpolicy.Mode]int{fullpolicy.Enforce: 126, fullpolicy.Audit: 0}[tc.mode]; code != want {
				t.Fatalf("control ENTRY exec: exit %d (%q %v), want %d", code, out, err, want)
			}
			ctl := health(t, node2, "node 2 after the control")
			if d := ctl.Counters[FailClosedRateEntry] - after.Counters[FailClosedRateEntry]; d != 1 {
				t.Fatalf("control: ENTRY +%d, want 1", d)
			}
			t.Logf("RESTART-LINEAGE %s/%s: %d task(s) re-adopted with a TASK each, %d owned births, ENTRY +0; control ENTRY +1",
				name, shape, keys, after.Attempts[0]-before.Attempts[0])
		})
	}
}
