package scanner

import (
	"bufio"
	"os"
	"runtime"
	"strconv"
	"strings"
)

// How much a worker can carry, worked out from the machine rather than set by
// hand, and lowered while memory runs short.
//
// A remote worker used to be told 8 whatever it ran on. On a 2 GB VPS that is
// eight httpx at ~180 MB each beside headless Chromium for screenshots, and
// the kernel's OOM killer took tools mid-task. Sizing from the box at start
// and backing off under pressure is what lets the same install command work
// on a 1 GB droplet and a 32 GB server.
const (
	// taskBudgetMB is what one task may need at its peak: httpx with its
	// fingerprint set loaded, or nuclei, or a Chromium tab.
	taskBudgetMB = 256
	// reserveMB is left for the worker itself, the OS and sshd: a box that
	// cannot be logged into is a box that cannot be fixed.
	reserveMB = 512
	// tasksPerCPU bounds a large-memory, few-CPU box: most stages wait on the
	// network, so a few tasks per core still keep it busy.
	tasksPerCPU = 4
	// autoMost is the ceiling for a size worked out on its own. A bigger
	// number is an explicit decision: set ASM_WORKER_MAX_CONCURRENCY.
	autoMost = 16

	// Below holdBelow of memory available, take nothing new; below
	// shedBelow, let finishing tasks go unreplaced until it recovers.
	holdBelow = 0.20
	shedBelow = 0.10
)

// autoConcurrency is how many tasks a machine with this much memory and
// these CPUs should run at once.
func autoConcurrency(totalMB, cpus int) int {
	n := (totalMB - reserveMB) / taskBudgetMB
	if c := cpus * tasksPerCPU; c > 0 && n > c {
		n = c
	}
	if n > autoMost {
		n = autoMost
	}
	if n < 1 {
		n = 1
	}
	return n
}

// effectiveConcurrency is what to report to the gateway now. The gateway
// leases what is reported less what this worker already holds, so reporting
// what is running takes nothing new, and one less than that lets the next
// task to finish go unreplaced. Never below 1: the gateway reads 0 as "not
// reported" and falls back to its default.
func effectiveConcurrency(configured, running int, availFrac float64) int {
	n := configured
	switch {
	case availFrac <= 0: // unknown: trust the configured number
	case availFrac < shedBelow:
		n = min(configured, running) - 1
	case availFrac < holdBelow:
		n = min(configured, running)
	}
	if n < 1 {
		n = 1
	}
	return n
}

// memory reports total and available memory in MB for this worker: the
// container's limit when it has one, otherwise the machine's. Zero total
// means it could not be read.
func memory() (totalMB, availMB int) {
	hostTotal, hostAvail := procMeminfo("/proc/meminfo")
	if limit, used, ok := cgroupMemory("/sys/fs/cgroup"); ok && (hostTotal == 0 || limit < hostTotal) {
		avail := limit - used
		if hostAvail > 0 && hostAvail < avail {
			avail = hostAvail
		}
		return limit, max(avail, 0)
	}
	return hostTotal, hostAvail
}

// availFraction is available memory over total, or 0 when unknown.
func availFraction() float64 {
	total, avail := memory()
	if total <= 0 {
		return 0
	}
	return float64(avail) / float64(total)
}

// resolveConcurrency is the configured number, or one worked out from the
// machine when none was set.
func resolveConcurrency(configured int) (n int, auto bool) {
	if configured > 0 {
		return configured, false
	}
	total, _ := memory()
	if total <= 0 {
		return 4, true // cannot tell: a number a small box survives
	}
	return autoConcurrency(total, runtime.NumCPU()), true
}

func procMeminfo(path string) (totalMB, availMB int) {
	f, err := os.Open(path)
	if err != nil {
		return 0, 0
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		fields := strings.Fields(sc.Text())
		if len(fields) < 2 {
			continue
		}
		kb, err := strconv.Atoi(fields[1])
		if err != nil {
			continue
		}
		switch fields[0] {
		case "MemTotal:":
			totalMB = kb / 1024
		case "MemAvailable:":
			availMB = kb / 1024
		}
	}
	return totalMB, availMB
}

// cgroupMemory reads a cgroup v2 memory limit and what is in use, less the
// reclaimable page cache. ok is false with no limit set ("max").
func cgroupMemory(dir string) (limitMB, usedMB int, ok bool) {
	raw, err := os.ReadFile(dir + "/memory.max")
	if err != nil {
		return 0, 0, false
	}
	limit, err := strconv.ParseInt(strings.TrimSpace(string(raw)), 10, 64)
	if err != nil { // "max"
		return 0, 0, false
	}
	raw, err = os.ReadFile(dir + "/memory.current")
	if err != nil {
		return 0, 0, false
	}
	cur, err := strconv.ParseInt(strings.TrimSpace(string(raw)), 10, 64)
	if err != nil {
		return 0, 0, false
	}
	if stat, err := os.ReadFile(dir + "/memory.stat"); err == nil {
		for _, line := range strings.Split(string(stat), "\n") {
			if v, found := strings.CutPrefix(line, "inactive_file "); found {
				if n, err := strconv.ParseInt(strings.TrimSpace(v), 10, 64); err == nil && n < cur {
					cur -= n
				}
			}
		}
	}
	return int(limit >> 20), int(cur >> 20), true
}
