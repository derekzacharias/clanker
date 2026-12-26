package patchmetrics

import (
	"regexp"
	"strconv"
	"strings"
	"time"
)

// OSSupportStatus returns conservative lifecycle context for a detected OS.
// It never replaces update evidence: a supported host can still have zero
// updates, and an end-of-servicing host is reported separately from
// "no applicable updates". Only dates published by the vendor are encoded;
// unknown distributions/releases stay "unknown".
func OSSupportStatus(osName, osVersion string, now time.Time) string {
	name := strings.ToLower(strings.TrimSpace(osName))
	ver := strings.ToLower(strings.TrimSpace(osVersion))
	combined := strings.TrimSpace(name + " " + ver)
	now = now.UTC()
	if combined == "" || name == "unknown" {
		return "unknown"
	}
	if strings.Contains(name, "windows") || strings.Contains(ver, "windows") {
		var eol time.Time
		switch {
		case strings.Contains(combined, "windows 11"):
			switch {
			case strings.Contains(combined, "21h2"):
				eol = time.Date(2024, 10, 8, 0, 0, 0, 0, time.UTC)
			case strings.Contains(combined, "22h2"):
				eol = time.Date(2025, 10, 14, 0, 0, 0, 0, time.UTC)
			case strings.Contains(combined, "23h2"):
				eol = time.Date(2026, 11, 10, 0, 0, 0, 0, time.UTC)
			case strings.Contains(combined, "24h2"):
				eol = time.Date(2027, 10, 12, 0, 0, 0, 0, time.UTC)
			case strings.Contains(combined, "25h2"):
				eol = time.Date(2028, 10, 10, 0, 0, 0, 0, time.UTC)
			}
		case strings.Contains(combined, "windows 10"):
			eol = time.Date(2025, 10, 14, 0, 0, 0, 0, time.UTC)
		case strings.Contains(combined, "server 2025"):
			eol = time.Date(2034, 10, 10, 0, 0, 0, 0, time.UTC)
		case strings.Contains(combined, "server 2022"):
			eol = time.Date(2031, 10, 14, 0, 0, 0, 0, time.UTC)
		case strings.Contains(combined, "server 2019"):
			eol = time.Date(2029, 1, 9, 0, 0, 0, 0, time.UTC)
		case strings.Contains(combined, "server 2016"):
			eol = time.Date(2027, 1, 12, 0, 0, 0, 0, time.UTC)
		case strings.Contains(combined, "server 2012"):
			eol = time.Date(2023, 10, 10, 0, 0, 0, 0, time.UTC)
		case strings.Contains(combined, "windows 8"):
			eol = time.Date(2023, 1, 10, 0, 0, 0, 0, time.UTC)
		case strings.Contains(combined, "windows 7"):
			eol = time.Date(2020, 1, 14, 0, 0, 0, 0, time.UTC)
		}
		if eol.IsZero() {
			return "unknown"
		}
		if now.After(eol) {
			return "end_of_servicing"
		}
		return "supported"
	}
	if strings.Contains(name, "ubuntu") || strings.Contains(combined, "ubuntu") {
		m := regexp.MustCompile(`(\d{2})\.(\d{2})`).FindStringSubmatch(combined)
		if len(m) == 3 {
			year, _ := strconv.Atoi(m[1])
			month, _ := strconv.Atoi(m[2])
			if year >= 24 {
				// Ubuntu LTS standard support: 5 years from release month.
				return lifecycleStatus(time.Date(2000+year, time.Month(month), 1, 0, 0, 0, 0, time.UTC).AddDate(5, 0, 0), now)
			}
			if year == 22 && month == 4 {
				return lifecycleStatus(time.Date(2027, 4, 1, 0, 0, 0, 0, time.UTC), now)
			}
			if year == 20 && month == 4 {
				return lifecycleStatus(time.Date(2025, 5, 1, 0, 0, 0, 0, time.UTC), now)
			}
		}
		return "unknown"
	}
	if strings.Contains(name, "debian") || strings.Contains(combined, "debian") {
		switch {
		case regexp.MustCompile(`\b12\b`).MatchString(combined):
			return lifecycleStatus(time.Date(2028, 6, 30, 0, 0, 0, 0, time.UTC), now)
		case regexp.MustCompile(`\b13\b`).MatchString(combined):
			return lifecycleStatus(time.Date(2030, 6, 30, 0, 0, 0, 0, time.UTC), now)
		case regexp.MustCompile(`\b11\b`).MatchString(combined):
			return lifecycleStatus(time.Date(2026, 8, 31, 0, 0, 0, 0, time.UTC), now)
		}
		return "unknown"
	}
	if strings.Contains(name, "rocky") || strings.Contains(name, "rhel") || strings.Contains(name, "red hat") || strings.Contains(combined, "rocky") {
		if regexp.MustCompile(`\b9\b`).MatchString(combined) {
			return lifecycleStatus(time.Date(2032, 5, 31, 0, 0, 0, 0, time.UTC), now)
		}
		if regexp.MustCompile(`\b8\b`).MatchString(combined) {
			return lifecycleStatus(time.Date(2029, 5, 31, 0, 0, 0, 0, time.UTC), now)
		}
		return "unknown"
	}
	return "unknown"
}

func lifecycleStatus(eol, now time.Time) string {
	if now.After(eol) {
		return "end_of_servicing"
	}
	return "supported"
}
