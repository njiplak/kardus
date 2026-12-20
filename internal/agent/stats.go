package agent

import (
	"bufio"
	"bytes"
	"context"
	"os"
	"path/filepath"
	goruntime "runtime"
	"strconv"
	"strings"

	"ilzam.dev/kardus/internal/protocol"
	"ilzam.dev/kardus/internal/runtime"
)

// StatsCollector gathers live host.stats for Layer 2 "defaults.host: auto" placement
// (docs/04-cli-and-host-protocol.md section 4.2).
type StatsCollector struct {
	// Root prefixes /proc and /etc paths (tests use a temp dir).
	Root     string
	DiskPath string
	Driver   runtime.Driver
	NumCPU   func() int
}

// Collect returns total/free CPU cores, RAM bytes, disk bytes, GPU count, and active box count.
func (c StatsCollector) Collect(ctx context.Context) (protocol.HostStats, error) {
	numCPU := c.NumCPU
	if numCPU == nil {
		numCPU = goruntime.NumCPU
	}
	totalCPUs := float64(numCPU())
	freeCPUs := totalCPUs

	if raw, err := os.ReadFile(filepath.Join(c.Root, "/proc/loadavg")); err == nil {
		if load1, ok := parseLoadAvg1(raw); ok {
			freeCPUs = max(0, totalCPUs-load1)
		}
	}

	var totalRAM, freeRAM int64
	if raw, err := os.ReadFile(filepath.Join(c.Root, "/proc/meminfo")); err == nil {
		totalRAM, freeRAM = parseMemInfo(raw)
	}

	diskPath := c.DiskPath
	if diskPath == "" {
		if home, err := os.UserHomeDir(); err == nil {
			diskPath = home
		} else {
			diskPath = "/"
		}
	}
	totalDisk, freeDisk := diskStats(diskPath)

	gpuCount := countCDIGPUs(c.Root)

	activeBoxes := 0
	if c.Driver != nil {
		// Pass empty owner filter to count all active Kardus boxes on the host when supported,
		// or fall back safely to 0 on error.
		if recs, err := c.Driver.List(ctx, "", ""); err == nil {
			for _, r := range recs {
				if r.Status == "running" {
					activeBoxes++
				}
			}
		}
	}

	return protocol.HostStats{
		TotalCPUs:      totalCPUs,
		FreeCPUs:       freeCPUs,
		TotalRAMBytes:  totalRAM,
		FreeRAMBytes:   freeRAM,
		TotalDiskBytes: totalDisk,
		FreeDiskBytes:  freeDisk,
		GPUCount:       gpuCount,
		ActiveBoxes:    activeBoxes,
	}, nil
}

func parseLoadAvg1(raw []byte) (float64, bool) {
	fields := strings.Fields(string(raw))
	if len(fields) == 0 {
		return 0, false
	}
	v, err := strconv.ParseFloat(fields[0], 64)
	if err != nil || v < 0 {
		return 0, false
	}
	return v, true
}

func parseMemInfo(raw []byte) (totalBytes, availBytes int64) {
	var memFree int64
	sc := bufio.NewScanner(bytes.NewReader(raw))
	for sc.Scan() {
		k, rest, ok := strings.Cut(sc.Text(), ":")
		if !ok {
			continue
		}
		fields := strings.Fields(rest)
		if len(fields) == 0 {
			continue
		}
		kb, err := strconv.ParseInt(fields[0], 10, 64)
		if err != nil || kb < 0 {
			continue
		}
		switch strings.TrimSpace(k) {
		case "MemTotal":
			totalBytes = kb * 1024
		case "MemAvailable":
			availBytes = kb * 1024
		case "MemFree":
			memFree = kb * 1024
		}
	}
	if availBytes == 0 {
		availBytes = memFree
	}
	return totalBytes, availBytes
}

func countCDIGPUs(root string) int {
	count := 0
	for _, dir := range []string{"/etc/cdi", "/var/run/cdi"} {
		entries, err := os.ReadDir(filepath.Join(root, dir))
		if err != nil {
			continue
		}
		for _, e := range entries {
			if e.IsDir() {
				continue
			}
			raw, err := os.ReadFile(filepath.Join(root, dir, e.Name()))
			if err == nil && strings.Contains(string(raw), "nvidia.com/gpu") {
				count++
			}
		}
	}
	return count
}
