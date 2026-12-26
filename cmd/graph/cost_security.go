package main

import (
	"fmt"
	"math"
	"strconv"
	"strings"

	"github.com/vulngraph/vulngraph/internal/app/costdata"
)

// Security spend rule settings. serve (GET /api/cost/security-anomalies, MCP)
// and the worker (the findings) both evaluate the rules, so both read them;
// set them alike on both or the page and the findings disagree.
const (
	costSecurityMinDailyUSDEnv     = "COST_SECURITY_MIN_DAILY_USD"
	costSecuritySpikeMultipleEnv   = "COST_SECURITY_SPIKE_MULTIPLE"
	costSecurityMinBaselineDaysEnv = "COST_SECURITY_MIN_BASELINE_DAYS"
	costSecurityEvalDaysEnv        = "COST_SECURITY_EVAL_DAYS"
	costSecurityInstanceClassesEnv = "COST_SECURITY_INSTANCE_CLASSES"
	costSecurityAllowedRegionsEnv  = "COST_SECURITY_ALLOWED_REGIONS"
)

// costSecurityMaxEvalDays leaves the 30-day usage window a baseline: the
// evaluated days plus the minimum baseline must fit in it.
const costSecurityMaxEvalDays = 14

// costSecurityThresholds reads the COST_SECURITY_* settings over the defaults.
// A malformed value is an error, never a silent default: a mistyped floor
// would quietly change what is reported.
func costSecurityThresholds(getenv func(string) string) (costdata.SecurityThresholds, error) {
	th := costdata.DefaultSecurityThresholds()
	var err error
	if th.MinDailyUSD, err = securityFloat(getenv, costSecurityMinDailyUSDEnv, th.MinDailyUSD, 0); err != nil {
		return th, err
	}
	if th.SpikeMultiple, err = securityFloat(getenv, costSecuritySpikeMultipleEnv, th.SpikeMultiple, 1); err != nil {
		return th, err
	}
	if th.MinBaselineDays, err = securityInt(getenv, costSecurityMinBaselineDaysEnv, th.MinBaselineDays, 1, 28); err != nil {
		return th, err
	}
	if th.EvalDays, err = securityInt(getenv, costSecurityEvalDaysEnv, th.EvalDays, 1, costSecurityMaxEvalDays); err != nil {
		return th, err
	}
	if th.EvalDays+th.MinBaselineDays > 30 {
		return th, fmt.Errorf("costSecurityThresholds: %s + %s must be at most 30, the days each usage query covers", costSecurityEvalDaysEnv, costSecurityMinBaselineDaysEnv)
	}
	if v, ok := securityList(getenv, costSecurityInstanceClassesEnv); ok {
		th.InstanceClasses = v
	}
	if v, ok := securityList(getenv, costSecurityAllowedRegionsEnv); ok {
		th.AllowedRegions = v
	}
	return th, nil
}

func securityFloat(getenv func(string) string, name string, def, minimum float64) (float64, error) {
	raw := strings.TrimSpace(getenv(name))
	if raw == "" {
		return def, nil
	}
	v, err := strconv.ParseFloat(raw, 64)
	if err != nil || math.IsNaN(v) || math.IsInf(v, 0) || v < minimum {
		return def, fmt.Errorf("costSecurityThresholds: %s=%q: want a number of at least %g", name, raw, minimum)
	}
	return v, nil
}

func securityInt(getenv func(string) string, name string, def, minimum, maximum int) (int, error) {
	raw := strings.TrimSpace(getenv(name))
	if raw == "" {
		return def, nil
	}
	v, err := strconv.Atoi(raw)
	if err != nil || v < minimum || v > maximum {
		return def, fmt.Errorf("costSecurityThresholds: %s=%q: want a whole number from %d to %d", name, raw, minimum, maximum)
	}
	return v, nil
}

// securityList reads a comma-separated list, lower-cased. Unset keeps the
// default; set to blanks or commas only (" ") it is an empty list.
func securityList(getenv func(string) string, name string) ([]string, bool) {
	raw := getenv(name)
	if raw == "" {
		return nil, false
	}
	out := []string{}
	for _, p := range strings.Split(raw, ",") {
		if p = strings.ToLower(strings.TrimSpace(p)); p != "" {
			out = append(out, p)
		}
	}
	return out, true
}
