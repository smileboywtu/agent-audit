package app

import (
	"os"
	"strconv"
	"strings"
	"sync"
	"time"
)

// hostSampler 保存两次快照之间的累计量，用于把 cgroup / proc 的单调计数换算成
// 瞬时百分比。首次调用没有基线，百分比返回 0。
type hostSampler struct {
	mu          sync.Mutex
	cgroupUsage uint64
	cgroupAt    time.Time
	procTotal   uint64
	procIdle    uint64
	procAt      time.Time
}

var sampler hostSampler

// cpuPercent 由累计 usec 差值除以经过的墙上时间得到“单核百分比”。
func cpuPercent(prevUsec, nowUsec uint64, elapsed time.Duration) float64 {
	if elapsed <= 0 || nowUsec <= prevUsec {
		return 0
	}
	seconds := elapsed.Seconds()
	return float64(nowUsec-prevUsec) / 1e6 / seconds * 100
}

// readCgroup 读取容器自身 cgroup v2 的 CPU 与内存。字段缺失时返回零值。
func readCgroup() (cpu float64, memBytes, memLimit uint64) {
	if raw, err := os.ReadFile("/sys/fs/cgroup/cpu.stat"); err == nil {
		if usec, ok := cgroupUsageUsec(string(raw)); ok {
			now := time.Now()
			sampler.mu.Lock()
			cpu = cpuPercent(sampler.cgroupUsage, usec, now.Sub(sampler.cgroupAt))
			sampler.cgroupUsage, sampler.cgroupAt = usec, now
			sampler.mu.Unlock()
		}
	}
	if raw, err := os.ReadFile("/sys/fs/cgroup/memory.current"); err == nil {
		memBytes, _ = strconv.ParseUint(strings.TrimSpace(string(raw)), 10, 64)
	}
	if raw, err := os.ReadFile("/sys/fs/cgroup/memory.max"); err == nil {
		value := strings.TrimSpace(string(raw))
		if value != "max" {
			memLimit, _ = strconv.ParseUint(value, 10, 64)
		}
	}
	return cpu, memBytes, memLimit
}

func cgroupUsageUsec(stat string) (uint64, bool) {
	for _, line := range strings.Split(stat, "\n") {
		if strings.HasPrefix(line, "usage_usec ") {
			value, err := strconv.ParseUint(strings.TrimSpace(strings.TrimPrefix(line, "usage_usec ")), 10, 64)
			return value, err == nil
		}
	}
	return 0, false
}

// readMachine 读取宿主机整体 CPU/内存/负载（容器内 /proc 反映宿主）。
func readMachine() MachineStats {
	stats := MachineStats{CPUCores: countCores()}
	if raw, err := os.ReadFile("/proc/stat"); err == nil {
		if total, idle, ok := parseProcStat(string(raw)); ok {
			now := time.Now()
			sampler.mu.Lock()
			stats.CPUPercent = procCPUPercent(sampler.procTotal, sampler.procIdle, total, idle, now.Sub(sampler.procAt))
			sampler.procTotal, sampler.procIdle, sampler.procAt = total, idle, now
			sampler.mu.Unlock()
		}
	}
	if raw, err := os.ReadFile("/proc/loadavg"); err == nil {
		fields := strings.Fields(string(raw))
		if len(fields) >= 3 {
			stats.Load1, _ = strconv.ParseFloat(fields[0], 64)
			stats.Load5, _ = strconv.ParseFloat(fields[1], 64)
			stats.Load15, _ = strconv.ParseFloat(fields[2], 64)
		}
	}
	if raw, err := os.ReadFile("/proc/meminfo"); err == nil {
		stats.MemoryTotalBytes, stats.MemoryAvailableBytes = parseMeminfo(string(raw))
		if stats.MemoryTotalBytes > 0 {
			used := stats.MemoryTotalBytes - stats.MemoryAvailableBytes
			stats.MemoryUsedPercent = float64(used) / float64(stats.MemoryTotalBytes) * 100
		}
	}
	return stats
}

func parseProcStat(stat string) (total, idle uint64, ok bool) {
	for _, line := range strings.Split(stat, "\n") {
		if !strings.HasPrefix(line, "cpu ") {
			continue
		}
		fields := strings.Fields(line)[1:]
		var sum, idleTicks uint64
		for i, field := range fields {
			value, err := strconv.ParseUint(field, 10, 64)
			if err != nil {
				return 0, 0, false
			}
			sum += value
			if i == 3 || i == 4 { // idle + iowait
				idleTicks += value
			}
		}
		return sum, idleTicks, true
	}
	return 0, 0, false
}

func procCPUPercent(prevTotal, prevIdle, total, idle uint64, elapsed time.Duration) float64 {
	if elapsed <= 0 || total <= prevTotal {
		return 0
	}
	totalDelta := total - prevTotal
	idleDelta := idle - prevIdle
	if idleDelta > totalDelta {
		idleDelta = totalDelta
	}
	return float64(totalDelta-idleDelta) / float64(totalDelta) * 100
}

func parseMeminfo(meminfo string) (total, available uint64) {
	for _, line := range strings.Split(meminfo, "\n") {
		fields := strings.Fields(line)
		if len(fields) < 2 {
			continue
		}
		value, err := strconv.ParseUint(fields[1], 10, 64)
		if err != nil {
			continue
		}
		switch fields[0] {
		case "MemTotal:":
			total = value * 1024
		case "MemAvailable:":
			available = value * 1024
		}
	}
	return total, available
}

func countCores() int {
	raw, err := os.ReadFile("/proc/cpuinfo")
	if err != nil {
		return 0
	}
	return strings.Count(string(raw), "\nprocessor")
}
