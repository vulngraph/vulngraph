package graphnative

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestParseDate(t *testing.T) {
	for _, c := range []struct {
		in   string
		want string
		ok   bool
	}{
		{"2024-03-15", "2024-03-15", true},
		{"2024-3-5", "2024-03-05", true},
		{"2024/03/05", "2024-03-05", true},
		{" 2024-03-05 ", "2024-03-05", true},
		{"2024-02-29", "2024-02-29", true},
		{"2023-02-29", "", false},
		{"2024-02-30", "", false},
		{"20240305", "", false},
		{"-0001-01-01", "", false},
		{"2024-03-15T10:00:00", "", false},
	} {
		d, ok := parseDate(c.in)
		assert.Equal(t, c.ok, ok, c.in)
		if ok {
			assert.Equal(t, c.want, dateString(d), c.in)
		}
	}
}

func TestParseTimestamp(t *testing.T) {
	for _, c := range []struct {
		in, want string
		ok       bool
	}{
		{"2024-03-15", "2024-03-15 00:00:00", true},
		{"2024-03-15 10:20:30", "2024-03-15 10:20:30", true},
		{"2024-03-15T10:20:30", "2024-03-15 10:20:30", true},
		{"2024-3-5 1:2:3", "2024-03-05 01:02:03", true},
		{"2024-03-15 10:20:30.5", "2024-03-15 10:20:30.5", true},
		{"2024-03-15 10:20:30.1234567", "2024-03-15 10:20:30.123456", true},
		{"2024-03-15 10:20:30Z", "2024-03-15 10:20:30", true},
		{"2024-03-15 10:20:30+02:00", "2024-03-15 08:20:30", true},
		{"2024-03-15 10:20:30+02", "2024-03-15 08:20:30", true},
		{"2024-03-15 10:20:30-0130", "2024-03-15 11:50:30", true},
		{"2024-03-15 10:20", "", false},
		{"2024-03-15 10:20:30 UTC", "", false},
	} {
		ts, ok := parseTimestamp(c.in)
		assert.Equal(t, c.ok, ok, c.in)
		if ok {
			assert.Equal(t, c.want, tsString(ts), c.in)
		}
	}
}

func TestParseIntervalAndString(t *testing.T) {
	for _, c := range []struct {
		in, want string
	}{
		{"1 day", "1 day"},
		{"3 days", "3 days"},
		{"36 hours", "36:00:00"},
		{"0 days", "00:00:00"},
		{"1 month", "1 month"},
		{"2 years", "2 years"},
		{"1 year 2 months 3 days 04:05:06.5", "1 year 2 months 3 days 04:05:06.5"},
		{"90 seconds", "00:01:30"},
		{"1 us", "00:00:00.000001"},
		{"1.5 days", "1 day 12:00:00"},
		{"1 week", "7 days"},
		{"1y 2mon 3d 4h 5m 6s", "1 year 2 months 3 days 04:05:06"},
		{"1 DAY", "1 day"},
		{"1day", "1 day"},
		{"10 seconds 500 milliseconds", "00:00:10.5"},
		{"1 decade", "10 years"},
	} {
		assert.Equal(t, c.want, intervalString(parseInterval(c.in)), c.in)
	}
}

func TestParseIntervalRefusals(t *testing.T) {
	for _, in := range []string{"-1 day", "nope", "1 hour 30", "10:00"} {
		assert.Panics(t, func() { parseInterval(in) }, in)
	}
}

func TestCalendarArithmetic(t *testing.T) {
	d := func(s string) dateVal { v, _ := parseDate(s); return v }
	assert.Equal(t, "2024-02-29", dateString(shiftDate(d("2024-01-31"), intervalVal{months: 1}, 1)))
	assert.Equal(t, "2024-02-29", dateString(shiftDate(d("2024-03-31"), intervalVal{months: 1}, -1)))
	assert.Equal(t, "2024-03-16", dateString(shiftDate(d("2024-03-15"), intervalVal{micros: 25 * microsPerHour}, 1)))
	assert.Equal(t, "2024-03-14", dateString(shiftDate(d("2024-03-15"), intervalVal{days: 1, micros: 12 * microsPerHour}, -1)))
	ts, _ := parseTimestamp("2024-01-31 10:00:00")
	assert.Equal(t, "2024-03-01 11:00:00", tsString(shiftTS(ts, intervalVal{months: 1, days: 1, micros: microsPerHour}, 1)))
}

func TestDateParts(t *testing.T) {
	ts, _ := parseTimestamp("2024-03-15 10:20:30.5")
	for _, c := range []struct {
		part string
		want int64
	}{
		{"year", 2024}, {"YR", 2024}, {"mon", 3}, {"dayofmonth", 15}, {"decade", 202}, {"century", 21},
		{"millennium", 3}, {"quarter", 1}, {"week", 11}, {"dayofweek", 5}, {"h", 10}, {"min", 20},
		{"sec", 30}, {"msec", 30500}, {"usec", 30500000},
	} {
		assert.Equal(t, c.want, extractPart(lookupPart(c.part), ts), c.part)
	}
	for _, bad := range []string{"doy", "dow", "weekday", "epoch", "isodow"} {
		assert.Panics(t, func() { lookupPart(bad) }, bad)
	}
}
