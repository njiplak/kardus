// Package hostfacts parses Linux host facts shared by the CLI probe (before the host
// agent exists) and the host agent host.info handler.
package hostfacts

import (
	"bufio"
	"bytes"
	"strconv"
	"strings"
)

// MinPodman is the minimum supported Podman version (docs/02 section 8.3).
var MinPodman = [3]int{4, 9, 0}

// MinSubIDs is the subordinate ID range size required for --userns=auto (docs/02 section 8.3).
const MinSubIDs = 655360

// MinSubIDsHardFloor is the size below which --userns=auto cannot allocate even one box.
const MinSubIDsHardFloor = 65536

// OSRelease holds ID and VERSION_ID from /etc/os-release.
type OSRelease struct {
	ID        string
	VersionID string
	Pretty    string
}

// ParseOSRelease parses /etc/os-release content.
func ParseOSRelease(data []byte) OSRelease {
	var r OSRelease
	sc := bufio.NewScanner(bytes.NewReader(data))
	for sc.Scan() {
		k, v, ok := strings.Cut(strings.TrimSpace(sc.Text()), "=")
		if !ok {
			continue
		}
		v = strings.Trim(v, `"'`)
		switch k {
		case "ID":
			r.ID = strings.ToLower(v)
		case "VERSION_ID":
			r.VersionID = v
		case "PRETTY_NAME":
			r.Pretty = v
		}
	}
	return r
}

// NormalizeArch maps "uname -m" output to a Go architecture name ("" when unsupported).
func NormalizeArch(uname string) string {
	switch strings.TrimSpace(uname) {
	case "x86_64", "amd64":
		return "amd64"
	case "aarch64", "arm64":
		return "arm64"
	default:
		return ""
	}
}

// ParseVersion parses "major.minor.patch" with optional suffixes ("5.0.3-dev").
func ParseVersion(s string) ([3]int, bool) {
	var v [3]int
	s = strings.TrimSpace(s)
	if s == "" {
		return v, false
	}
	parts := strings.SplitN(s, ".", 3)
	for i, p := range parts {
		end := 0
		for end < len(p) && p[end] >= '0' && p[end] <= '9' {
			end++
		}
		if end == 0 {
			return v, false
		}
		n, err := strconv.Atoi(p[:end])
		if err != nil {
			return v, false
		}
		v[i] = n
	}
	return v, true
}

// AtLeast reports whether v >= min.
func AtLeast(v, min [3]int) bool {
	for i := range v {
		if v[i] != min[i] {
			return v[i] > min[i]
		}
	}
	return true
}

// SubIDRange is one line of /etc/subuid or /etc/subgid.
type SubIDRange struct {
	Owner string
	Start int64
	Count int64
}

// ParseSubIDs parses /etc/subuid or /etc/subgid.
func ParseSubIDs(data []byte) []SubIDRange {
	var out []SubIDRange
	sc := bufio.NewScanner(bytes.NewReader(data))
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		f := strings.Split(line, ":")
		if len(f) != 3 {
			continue
		}
		start, err1 := strconv.ParseInt(f[1], 10, 64)
		count, err2 := strconv.ParseInt(f[2], 10, 64)
		if err1 != nil || err2 != nil || count <= 0 {
			continue
		}
		out = append(out, SubIDRange{Owner: f[0], Start: start, Count: count})
	}
	return out
}

// SubIDSummary returns the total subordinate IDs owned by user (by name or numeric uid)
// and whether any of them overlaps a range of another owner.
func SubIDSummary(ranges []SubIDRange, user, uid string) (count int64, overlap bool) {
	mine := func(r SubIDRange) bool { return r.Owner == user || (uid != "" && r.Owner == uid) }
	for _, r := range ranges {
		if !mine(r) {
			continue
		}
		count += r.Count
		for _, o := range ranges {
			if mine(o) {
				continue
			}
			if r.Start < o.Start+o.Count && o.Start < r.Start+r.Count {
				overlap = true
			}
		}
	}
	return count, overlap
}

// NextFreeSubIDStart returns the first ID after every existing range, at least 100000.
func NextFreeSubIDStart(ranges []SubIDRange) int64 {
	next := int64(100000)
	for _, r := range ranges {
		if end := r.Start + r.Count; end > next {
			next = end
		}
	}
	return next
}

// ParseControllers splits a cgroup.controllers file.
func ParseControllers(data []byte) []string {
	return strings.Fields(string(data))
}
