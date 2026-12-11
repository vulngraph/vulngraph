package graphnative

// temporal.go — the dialect's DATE, TIMESTAMP and INTERVAL values: parsing,
// formatting, calendar arithmetic and comparison, as measured on the graph engine.

import (
	"math"
	"strconv"
	"strings"
	"time"
)

// dateVal is a DATE: days since 1970-01-01.
type dateVal int32

// tsVal is a TIMESTAMP: microseconds since the Unix epoch, UTC.
type tsVal int64

// intervalVal is an INTERVAL. The dialect keeps its parts apart: a month is not a
// fixed number of days until it is converted (30 of them, as the graph engine
// binding converts it to a Go duration).
type intervalVal struct {
	months, days int32
	micros       int64
}

const (
	microsPerSecond = int64(1_000_000)
	microsPerMinute = 60 * microsPerSecond
	microsPerHour   = 60 * microsPerMinute
	microsPerDay    = 24 * microsPerHour
	daysPerMonth    = 30
)

func (d dateVal) time() time.Time { return time.Unix(int64(d)*86400, 0).UTC() }

func dateOf(t time.Time) dateVal {
	return dateVal(time.Date(t.Year(), t.Month(), t.Day(), 0, 0, 0, 0, time.UTC).Unix() / 86400)
}

func (t tsVal) time() time.Time { return time.UnixMicro(int64(t)).UTC() }

func tsOf(t time.Time) tsVal { return tsVal(t.UnixMicro()) }

func (d dateVal) ts() tsVal { return tsVal(int64(d) * microsPerDay) }

// duration is the Go value the graph engine binding returns for an INTERVAL.
func (iv intervalVal) duration() time.Duration {
	days := int64(iv.months)*daysPerMonth + int64(iv.days)
	return time.Duration(days*microsPerDay+iv.micros) * time.Microsecond
}

// normalized carries micros into days and days into months, the order
// The dialect compares intervals in (measured: 1 day > 23 hours), while equality
// compares the parts as written (measured: 30 days <> 1 month).
func (iv intervalVal) normalized() (int64, int64, int64) {
	micros := iv.micros
	days := int64(iv.days) + micros/microsPerDay
	micros %= microsPerDay
	months := int64(iv.months) + days/daysPerMonth
	days %= daysPerMonth
	return months, days, micros
}

// parseDate reads YYYY-M-D, with - or / between the parts and surrounding
// spaces ignored (measured); a day the month does not have is refused.
func parseDate(s string) (dateVal, bool) {
	t := strings.TrimSpace(s)
	sep := "-"
	if strings.Contains(t, "/") {
		sep = "/"
	}
	parts := strings.Split(t, sep)
	if len(parts) != 3 {
		return 0, false
	}
	y, e1 := strconv.Atoi(parts[0])
	m, e2 := strconv.Atoi(parts[1])
	d, e3 := strconv.Atoi(parts[2])
	if e1 != nil || e2 != nil || e3 != nil || parts[0] == "" || parts[0][0] == '-' || parts[0][0] == '+' {
		return 0, false
	}
	return makeDate(y, m, d)
}

func makeDate(y, m, d int) (dateVal, bool) {
	if m < 1 || m > 12 || d < 1 || y < 0 || y > 294247 {
		return 0, false
	}
	tm := time.Date(y, time.Month(m), d, 0, 0, 0, 0, time.UTC)
	if tm.Day() != d {
		return 0, false
	}
	return dateOf(tm), true
}

func castDate(s string) dateVal {
	d, ok := parseDate(s)
	if !ok {
		fail(ClassRuntime, "Conversion exception: Error occurred during parsing date. Given: \"%s\". Expected format: (YYYY-MM-DD)", s)
	}
	return d
}

// parseTimestamp reads a date, optionally followed by ' ' or 'T',
// H:M:S[.f] and an offset (Z, ±HH, ±HH:MM, ±HHMM). The graph engine ignores the
// offset (measured: …10:20:30+02:00 equals …10:20:30); the native engine
// applies it, a deliberate deviation that keeps the instant correct.
func parseTimestamp(s string) (tsVal, bool) {
	t := strings.TrimSpace(s)
	i := strings.IndexAny(t, " T")
	if i < 0 {
		d, ok := parseDate(t)
		return d.ts(), ok
	}
	d, ok := parseDate(t[:i])
	if !ok {
		return 0, false
	}
	rest := t[i+1:]
	offset := int64(0)
	if j := strings.IndexAny(rest, "Z+-"); j >= 0 {
		var ok bool
		if offset, ok = parseOffset(rest[j:]); !ok {
			return 0, false
		}
		rest = rest[:j]
	}
	micros, ok := parseClock(rest)
	if !ok {
		return 0, false
	}
	return tsVal(int64(d.ts()) + micros - offset), true
}

func parseOffset(s string) (int64, bool) {
	if s == "Z" {
		return 0, true
	}
	sign := int64(1)
	if s[0] == '-' {
		sign = -1
	}
	digits := strings.ReplaceAll(s[1:], ":", "")
	if len(digits) != 2 && len(digits) != 4 {
		return 0, false
	}
	h, err := strconv.Atoi(digits[:2])
	if err != nil {
		return 0, false
	}
	m := 0
	if len(digits) == 4 {
		if m, err = strconv.Atoi(digits[2:]); err != nil {
			return 0, false
		}
	}
	return sign * (int64(h)*microsPerHour + int64(m)*microsPerMinute), true
}

// parseClock reads H:M:S[.f] to microseconds; more than six fraction digits
// are cut (measured).
func parseClock(s string) (int64, bool) {
	parts := strings.Split(strings.TrimSpace(s), ":")
	if len(parts) != 3 {
		return 0, false
	}
	h, e1 := strconv.Atoi(parts[0])
	m, e2 := strconv.Atoi(parts[1])
	secText, frac, _ := strings.Cut(parts[2], ".")
	sec, e3 := strconv.Atoi(secText)
	if e1 != nil || e2 != nil || e3 != nil || h < 0 || m < 0 || m > 59 || sec < 0 || sec > 59 {
		return 0, false
	}
	micros := int64(h)*microsPerHour + int64(m)*microsPerMinute + int64(sec)*microsPerSecond
	if frac != "" {
		frac = (frac + "000000")[:6]
		f, err := strconv.Atoi(frac)
		if err != nil {
			return 0, false
		}
		micros += int64(f)
	}
	return micros, true
}

func castTimestamp(s string) tsVal {
	t, ok := parseTimestamp(s)
	if !ok {
		fail(ClassRuntime, "Conversion exception: Error occurred during parsing TIMESTAMP. Given: \"%s\". Expected format: (YYYY-MM-DD hh:mm:ss[.zzzzzz][+-TT[:tt]])", s)
	}
	return t
}

// datePart is a specifier the dialect accepts in date_part, date_trunc and an
// interval's text, by every spelling it accepts (measured: y, yr, mon,
// mons, hr, min, sec, msec, usec, dayofmonth; not doy, dow or weekday).
type datePart int

const (
	partYear datePart = iota
	partMonth
	partDay
	partDecade
	partCentury
	partMillennium
	partQuarter
	partWeek
	partDayOfWeek
	partHour
	partMinute
	partSecond
	partMillisecond
	partMicrosecond
)

var datePartNames = map[string]datePart{}

func init() {
	for part, names := range map[datePart]string{
		partYear: "year years y yr yrs", partMonth: "month months mon mons", partDay: "day days d dayofmonth",
		partDecade: "decade decades", partCentury: "century centuries", partMillennium: "millennium millennia millenium",
		partQuarter: "quarter quarters", partWeek: "week weeks w weekofyear", partDayOfWeek: "dayofweek",
		partHour: "hour hours h hr hrs", partMinute: "minute minutes m min mins", partSecond: "second seconds s sec secs",
		partMillisecond: "millisecond milliseconds ms msec msecs msecond mseconds",
		partMicrosecond: "microsecond microseconds us usec usecs usecond useconds",
	} {
		for _, n := range strings.Fields(names) {
			datePartNames[n] = part
		}
	}
}

func lookupPart(s string) datePart {
	p, ok := datePartNames[strings.ToLower(strings.TrimSpace(s))]
	if !ok {
		fail(ClassRuntime, "Conversion exception: Unrecognized interval specifier string: %s.", s)
	}
	return p
}

// parseInterval reads the dialect's interval text: amounts with units ("1 year
// 2 months", "1.5 days", "3d 4h") and an optional H:M:S[.f] clock. A sign
// is refused (measured: '-1 day' does not parse).
func parseInterval(s string) intervalVal {
	bad := func(detail string) {
		fail(ClassRuntime, "Conversion exception: Error occurred during parsing interval. %s", detail)
	}
	var iv intervalVal
	t := strings.TrimSpace(s)
	for t != "" {
		if strings.Contains(strings.Fields(t)[0], ":") {
			clock := strings.Fields(t)[0]
			micros, ok := parseClock(clock)
			if !ok {
				fail(ClassRuntime, "Conversion exception: Error occurred during parsing time. Given: \"%s\".", clock)
			}
			iv.micros += micros
			t = strings.TrimSpace(t[len(clock):])
			continue
		}
		i := 0
		for i < len(t) && (t[i] >= '0' && t[i] <= '9' || t[i] == '.') {
			i++
		}
		if i == 0 {
			bad("Given: \"" + s + "\".")
		}
		amount, err := strconv.ParseFloat(t[:i], 64)
		if err != nil {
			bad("Given: \"" + s + "\".")
		}
		t = strings.TrimLeft(t[i:], " ")
		j := 0
		for j < len(t) && (t[j] >= 'a' && t[j] <= 'z' || t[j] >= 'A' && t[j] <= 'Z') {
			j++
		}
		if j == 0 {
			bad("Field name is missing.")
		}
		part, ok := datePartNames[strings.ToLower(t[:j])]
		if !ok {
			bad("Given: \"" + s + "\".")
		}
		t = strings.TrimSpace(t[j:])
		iv.add(part, amount)
	}
	return iv
}

// add adds amount of a unit; a fraction carries into the next smaller part
// (measured: 1.5 days is 1 day 12 hours).
func (iv *intervalVal) add(part datePart, amount float64) {
	whole, frac := math.Modf(amount)
	switch part {
	case partMillennium, partCentury, partDecade, partYear:
		years := map[datePart]float64{partMillennium: 1000, partCentury: 100, partDecade: 10, partYear: 1}[part]
		months := amount * years * 12
		iv.months += int32(months)
		iv.add(partDay, (months-math.Trunc(months))*daysPerMonth)
	case partQuarter:
		iv.add(partMonth, amount*3)
	case partMonth:
		iv.months += int32(whole)
		iv.add(partDay, frac*daysPerMonth)
	case partWeek:
		iv.add(partDay, amount*7)
	case partDay:
		iv.days += int32(whole)
		iv.micros += int64(math.Round(frac * float64(microsPerDay)))
	default:
		unit := map[datePart]int64{partHour: microsPerHour, partMinute: microsPerMinute, partSecond: microsPerSecond,
			partMillisecond: 1000, partMicrosecond: 1}[part]
		iv.micros += int64(math.Round(amount * float64(unit)))
	}
}

// dateString is YYYY-MM-DD.
func dateString(d dateVal) string { return d.time().Format("2006-01-02") }

// tsString is YYYY-MM-DD hh:mm:ss[.f], the fraction without trailing zeros
// (measured: …10:20:30.12).
func tsString(t tsVal) string {
	tm := t.time()
	out := tm.Format("2006-01-02 15:04:05")
	if us := tm.Nanosecond() / 1000; us != 0 {
		out += strings.TrimRight("."+strconv.Itoa(1_000_000 + us)[1:], "0")
	}
	return out
}

// intervalString is the dialect's interval text (measured: "1 year 2 months 3
// days 04:05:06.5", "36:00:00", "00:00:00" for zero).
func intervalString(iv intervalVal) string {
	var parts []string
	unit := func(n int64, one, many string) {
		if n == 1 || n == -1 {
			parts = append(parts, strconv.FormatInt(n, 10)+" "+one)
		} else if n != 0 {
			parts = append(parts, strconv.FormatInt(n, 10)+" "+many)
		}
	}
	unit(int64(iv.months/12), "year", "years")
	unit(int64(iv.months%12), "month", "months")
	unit(int64(iv.days), "day", "days")
	if iv.micros != 0 || len(parts) == 0 {
		m := iv.micros
		sign := ""
		if m < 0 {
			sign, m = "-", -m
		}
		clock := sign + pad2(m/microsPerHour) + ":" + pad2(m%microsPerHour/microsPerMinute) + ":" + pad2(m%microsPerMinute/microsPerSecond)
		if us := m % microsPerSecond; us != 0 {
			clock += strings.TrimRight("."+strconv.FormatInt(1_000_000+us, 10)[1:], "0")
		}
		parts = append(parts, clock)
	}
	return strings.Join(parts, " ")
}

func pad2(n int64) string {
	if n < 10 {
		return "0" + strconv.FormatInt(n, 10)
	}
	return strconv.FormatInt(n, 10)
}

// addMonths moves a date by months, clamping the day to the month's last
// (measured: 2024-01-31 + 1 month is 2024-02-29).
func addMonths(t time.Time, months int) time.Time {
	y, m, d := t.Date()
	first := time.Date(y, m+time.Month(months), 1, 0, 0, 0, 0, time.UTC)
	last := first.AddDate(0, 1, -1).Day()
	return time.Date(first.Year(), first.Month(), min(d, last), t.Hour(), t.Minute(), t.Second(), t.Nanosecond(), time.UTC)
}

// shiftTS adds an interval (sign 1) or subtracts it (sign -1).
func shiftTS(t tsVal, iv intervalVal, sign int) tsVal {
	tm := addMonths(t.time(), sign*int(iv.months))
	return tsVal(tsOf(tm)) + tsVal(int64(sign)*(int64(iv.days)*microsPerDay+iv.micros))
}

// shiftDate is a date moved by an interval's months and days, its
// microseconds counted as whole days toward zero (measured: + 25 hours is
// the next day, - 1 day 12 hours the day before).
func shiftDate(d dateVal, iv intervalVal, sign int) dateVal {
	days := int64(iv.days) + iv.micros/microsPerDay
	t := addMonths(d.time(), sign*int(iv.months))
	return dateOf(t) + dateVal(int64(sign)*days)
}

// extractPart is date_part(part, v) of a DATE, TIMESTAMP or INTERVAL.
func extractPart(part datePart, v any) int64 {
	if iv, ok := v.(intervalVal); ok {
		switch part {
		case partYear:
			return int64(iv.months / 12)
		case partMonth:
			return int64(iv.months % 12)
		case partDay:
			return int64(iv.days)
		case partHour:
			return iv.micros / microsPerHour
		case partMinute:
			return iv.micros % microsPerHour / microsPerMinute
		}
		// The graph engine fails an assertion on the other parts (measured).
		fail(ClassRuntime, "Assertion failed in file \"interval_t.cpp\": UNREACHABLE_CODE")
	}
	var tm time.Time
	switch x := v.(type) {
	case dateVal:
		tm = x.time()
	case tsVal:
		tm = x.time()
	}
	y := int64(tm.Year())
	switch part {
	case partYear:
		return y
	case partMonth:
		return int64(tm.Month())
	case partDay:
		return int64(tm.Day())
	case partDecade:
		return y / 10
	case partCentury:
		return (y-1)/100 + 1
	case partMillennium:
		return (y-1)/1000 + 1
	case partQuarter:
		return (int64(tm.Month())-1)/3 + 1
	case partWeek:
		_, w := tm.ISOWeek()
		return int64(w)
	case partDayOfWeek:
		return int64(tm.Weekday())
	case partHour:
		return int64(tm.Hour())
	case partMinute:
		return int64(tm.Minute())
	case partSecond:
		return int64(tm.Second())
	case partMillisecond:
		return int64(tm.Second())*1000 + int64(tm.Nanosecond()/1_000_000)
	}
	return int64(tm.Second())*1_000_000 + int64(tm.Nanosecond()/1000)
}

// truncTime is date_trunc on a UTC time (measured: week starts Monday,
// decade 2020, century and millennium 2000 for 2024).
func truncTime(part datePart, tm time.Time) time.Time {
	y, m, d := tm.Date()
	day := time.Date(y, m, d, 0, 0, 0, 0, time.UTC)
	switch part {
	case partMillennium:
		return time.Date(y/1000*1000, 1, 1, 0, 0, 0, 0, time.UTC)
	case partCentury:
		return time.Date(y/100*100, 1, 1, 0, 0, 0, 0, time.UTC)
	case partDecade:
		return time.Date(y/10*10, 1, 1, 0, 0, 0, 0, time.UTC)
	case partYear:
		return time.Date(y, 1, 1, 0, 0, 0, 0, time.UTC)
	case partQuarter:
		return time.Date(y, (m-1)/3*3+1, 1, 0, 0, 0, 0, time.UTC)
	case partMonth:
		return time.Date(y, m, 1, 0, 0, 0, 0, time.UTC)
	case partWeek:
		return day.AddDate(0, 0, -((int(tm.Weekday()) + 6) % 7))
	case partDay, partDayOfWeek:
		return day
	case partHour:
		return tm.Truncate(time.Hour)
	case partMinute:
		return tm.Truncate(time.Minute)
	case partSecond:
		return tm.Truncate(time.Second)
	case partMillisecond:
		return tm.Truncate(time.Millisecond)
	}
	return tm
}
