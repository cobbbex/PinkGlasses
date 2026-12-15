package scanner

import (
	"os"
	"path/filepath"
	"testing"
)

func TestAutoConcurrency(t *testing.T) {
	for _, c := range []struct {
		name          string
		totalMB, cpus int
		want          int
	}{
		{"2 GB / 2 CPU droplet", 1967, 2, 5},
		{"1 GB droplet", 981, 1, 1},
		{"512 MB: still one", 512, 1, 1},
		{"4 GB / 2 CPU: CPU-bound", 3900, 2, 8},
		{"big host: capped", 32000, 16, autoMost},
	} {
		if got := autoConcurrency(c.totalMB, c.cpus); got != c.want {
			t.Errorf("%s: got %d, want %d", c.name, got, c.want)
		}
	}
}

func TestEffectiveConcurrency(t *testing.T) {
	for _, c := range []struct {
		name                string
		configured, running int
		avail               float64
		want                int
	}{
		{"plenty of memory", 5, 3, 0.60, 5},
		{"unknown memory: trust config", 5, 3, 0, 5},
		{"short: hold at what runs", 5, 3, 0.15, 3},
		{"short, running more than configured", 5, 7, 0.15, 5},
		{"very short: shed one", 5, 3, 0.05, 2},
		{"very short, nothing running: still 1", 5, 0, 0.05, 1},
		{"short, nothing running: still 1", 5, 0, 0.15, 1},
	} {
		if got := effectiveConcurrency(c.configured, c.running, c.avail); got != c.want {
			t.Errorf("%s: got %d, want %d", c.name, got, c.want)
		}
	}
}

func TestMemoryReaders(t *testing.T) {
	dir := t.TempDir()
	mi := filepath.Join(dir, "meminfo")
	os.WriteFile(mi, []byte("MemTotal:        2014208 kB\nMemFree:          100000 kB\nMemAvailable:     409600 kB\n"), 0o644)
	if total, avail := procMeminfo(mi); total != 1967 || avail != 400 {
		t.Errorf("meminfo: got %d/%d MB", total, avail)
	}

	cg := filepath.Join(dir, "cg")
	os.Mkdir(cg, 0o755)
	os.WriteFile(filepath.Join(cg, "memory.max"), []byte("max\n"), 0o644)
	if _, _, ok := cgroupMemory(cg); ok {
		t.Error(`"max" must read as no limit`)
	}
	os.WriteFile(filepath.Join(cg, "memory.max"), []byte("1073741824\n"), 0o644)    // 1 GiB
	os.WriteFile(filepath.Join(cg, "memory.current"), []byte("805306368\n"), 0o644) // 768 MiB
	os.WriteFile(filepath.Join(cg, "memory.stat"), []byte("anon 1\ninactive_file 268435456\n"), 0o644)
	limit, used, ok := cgroupMemory(cg)
	if !ok || limit != 1024 || used != 512 {
		t.Errorf("cgroup: got limit=%d used=%d ok=%v, want 1024/512 (page cache not counted)", limit, used, ok)
	}
}
