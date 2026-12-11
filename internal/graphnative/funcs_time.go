package graphnative

// funcs_time.go — the dialect's date, timestamp and interval functions, with the
// names, casts and refusals measured on the graph engine.

import (
	"time"
)

// timeAliases are alternative names the graph engine binds to, and names columns
// by, one function (measured: date('…') is TO_DATE(…)).
var timeAliases = map[string]string{
	"DATE": "TO_DATE", "INTERVAL": "TO_INTERVAL", "DURATION": "TO_INTERVAL",
}

func addTimeFuncs(m map[string]scalarFunc) {
	m["TO_DATE"] = scalarFunc{1, 1, fromString("TO_DATE", tDate)}
	m["TIMESTAMP"] = scalarFunc{1, 1, fromString("TIMESTAMP", tTimestamp)}
	m["TO_INTERVAL"] = scalarFunc{1, 1, fromString("TO_INTERVAL", tInterval)}
	m["CURRENT_DATE"] = scalarFunc{0, 0, func(*binder, []*cexpr) *cexpr {
		return &cexpr{k: tDate, eval: func(*runner, []any) any { return dateOf(time.Now().UTC()) }}
	}}
	m["CURRENT_TIMESTAMP"] = scalarFunc{0, 0, func(*binder, []*cexpr) *cexpr {
		return &cexpr{k: tTimestamp, eval: func(*runner, []any) any { return tsOf(time.Now()) }}
	}}
	m["DATE_PART"] = scalarFunc{2, 2, bindDatePart}
	m["DATE_TRUNC"] = scalarFunc{2, 2, bindDateTrunc}
	m["MAKE_DATE"] = scalarFunc{3, 3, bindMakeDate}
	m["DAYNAME"] = scalarFunc{1, 1, calendarFunc("DAYNAME", tString, func(t time.Time) any { return t.Weekday().String() })}
	m["MONTHNAME"] = scalarFunc{1, 1, calendarFunc("MONTHNAME", tString, func(t time.Time) any { return t.Month().String() })}
	m["LAST_DAY"] = scalarFunc{1, 1, calendarFunc("LAST_DAY", tDate, func(t time.Time) any {
		y, mo, _ := t.Date()
		return dateOf(time.Date(y, mo+1, 0, 0, 0, 0, 0, time.UTC))
	})}
	m["CENTURY"] = scalarFunc{1, 1, timestampFunc("CENTURY", tInt64, func(t tsVal) any { return extractPart(partCentury, t) })}
	m["TO_EPOCH_MS"] = scalarFunc{1, 1, timestampFunc("TO_EPOCH_MS", tInt64, func(t tsVal) any { return floorDiv(int64(t), 1000) })}
	m["EPOCH_MS"] = scalarFunc{1, 1, intervalCtor("EPOCH_MS", tTimestamp, func(n int64) any { return tsVal(n * 1000) })}
	m["TO_TIMESTAMP"] = scalarFunc{1, 1, func(b *binder, args []*cexpr) *cexpr {
		e := doubleFunc("TO_TIMESTAMP", func([]float64) float64 { return 0 })(b, args)
		e.k = tTimestamp
		a := args[0]
		e.eval = func(r *runner, row []any) any {
			v := a.eval(r, row)
			if v == nil {
				return nil
			}
			return tsVal(int64(toFloat(v) * float64(microsPerSecond)))
		}
		return e
	}}
	for name, unit := range map[string]intervalVal{
		"TO_YEARS": {months: 12}, "TO_MONTHS": {months: 1}, "TO_DAYS": {days: 1}, "TO_HOURS": {micros: microsPerHour},
		"TO_MINUTES": {micros: microsPerMinute}, "TO_SECONDS": {micros: microsPerSecond}, "TO_MILLISECONDS": {micros: 1000},
		"TO_MICROSECONDS": {micros: 1},
	} {
		m[name] = scalarFunc{1, 1, intervalCtor(name, tInterval, func(n int64) any {
			return intervalVal{months: unit.months * int32(n), days: unit.days * int32(n), micros: unit.micros * n}
		})}
	}
	m["GREATEST"] = scalarFunc{1, -1, bindExtreme("GREATEST", 1)}
	m["LEAST"] = scalarFunc{1, -1, bindExtreme("LEAST", -1)}
}

func floorDiv(a, b int64) int64 {
	q := a / b
	if (a%b != 0) && ((a < 0) != (b < 0)) {
		q--
	}
	return q
}

// fromString is TO_DATE, TIMESTAMP and TO_INTERVAL: a STRING parsed, any
// other argument cast to STRING first (measured: timestamp(date(…)) is
// TIMESTAMP(CAST(TO_DATE(…), STRING))).
func fromString(name string, k kind) func(*binder, []*cexpr) *cexpr {
	return func(_ *binder, args []*cexpr) *cexpr {
		stringArg(name, args, 0)
		return nullable(k, args, func(r *runner, v []any) any { return r.castValue(v[0], k) })
	}
}

// temporalArg refuses an argument that is not a DATE or TIMESTAMP.
func temporalArg(name string, a *cexpr, intervalOK bool) {
	if a.k != tDate && a.k != tTimestamp && a.k != tAny && (!intervalOK || a.k != tInterval) {
		fail(ClassRejected, "Binder exception: Function %s did not receive correct arguments:\nActual:   (%s)\nExpected: (DATE) -> DATE\n          (TIMESTAMP) -> TIMESTAMP\n", name, typeName(a))
	}
}

func asTime(v any) time.Time {
	if d, ok := v.(dateVal); ok {
		return d.time()
	}
	return v.(tsVal).time()
}

// bindDatePart is DATE_PART(part, x) of a DATE, TIMESTAMP or INTERVAL.
func bindDatePart(_ *binder, args []*cexpr) *cexpr {
	stringArg("DATE_PART", args, 0)
	temporalArg("DATE_PART", args[1], true)
	return nullable(tInt64, args, func(_ *runner, v []any) any {
		return extractPart(lookupPart(v[0].(string)), v[1])
	})
}

// bindDateTrunc is DATE_TRUNC(part, x); a DATE stays a DATE, so a part
// smaller than a day leaves it as it is (measured).
func bindDateTrunc(_ *binder, args []*cexpr) *cexpr {
	stringArg("DATE_TRUNC", args, 0)
	temporalArg("DATE_TRUNC", args[1], false)
	return nullable(args[1].k, args, func(_ *runner, v []any) any {
		t := truncTime(lookupPart(v[0].(string)), asTime(v[1]))
		if _, ok := v[1].(dateVal); ok {
			return dateOf(t)
		}
		return tsOf(t)
	})
}

func bindMakeDate(_ *binder, args []*cexpr) *cexpr {
	for i, a := range args {
		if a.k != tInt64 && a.k != tInt32 && a.k != tAny {
			fail(ClassRejected, "Binder exception: Function MAKE_DATE did not receive correct arguments:\nActual:   (%s,%s,%s)\nExpected: (INT64,INT64,INT64) -> DATE\n", typeName(args[0]), typeName(args[1]), typeName(args[2]))
		}
		args[i] = castTo(a, tInt64)
	}
	return nullable(tDate, args, func(_ *runner, v []any) any {
		y, m, d := toInt64(v[0]), toInt64(v[1]), toInt64(v[2])
		dv, ok := makeDate(int(y), int(m), int(d))
		if !ok {
			fail(ClassRuntime, "Conversion exception: Date out of range: %d-%d-%d.", y, m, d)
		}
		return dv
	})
}

// calendarFunc is a function of a DATE or TIMESTAMP's calendar date.
func calendarFunc(name string, k kind, f func(time.Time) any) func(*binder, []*cexpr) *cexpr {
	return func(_ *binder, args []*cexpr) *cexpr {
		temporalArg(name, args[0], false)
		return nullable(k, args, func(_ *runner, v []any) any { return f(asTime(v[0])) })
	}
}

// timestampFunc is a function of a TIMESTAMP; a DATE is cast (measured:
// CENTURY(CAST(TO_DATE(…), TIMESTAMP))).
func timestampFunc(name string, k kind, f func(tsVal) any) func(*binder, []*cexpr) *cexpr {
	return func(_ *binder, args []*cexpr) *cexpr {
		temporalArg(name, args[0], false)
		args[0] = castTo(args[0], tTimestamp)
		return nullable(k, args, func(_ *runner, v []any) any { return f(v[0].(tsVal)) })
	}
}

// intervalCtor is a function of one INT64 (TO_DAYS(3), EPOCH_MS(…)); a
// DOUBLE is refused (measured).
func intervalCtor(name string, k kind, f func(int64) any) func(*binder, []*cexpr) *cexpr {
	return func(_ *binder, args []*cexpr) *cexpr {
		if a := args[0]; a.k != tInt64 && a.k != tInt32 && a.k != tAny {
			fail(ClassRejected, "Binder exception: Function %s did not receive correct arguments:\nActual:   (%s)\nExpected: (INT64) -> %s\n", name, typeName(a), k)
		}
		args[0] = castTo(args[0], tInt64)
		return nullable(k, args, func(_ *runner, v []any) any { return f(toInt64(v[0])) })
	}
}

// bindExtreme is GREATEST and LEAST: two DATEs or TIMESTAMPs only
// (measured: two INT64s and three DATEs are both refused).
func bindExtreme(name string, dir int) func(*binder, []*cexpr) *cexpr {
	return func(_ *binder, args []*cexpr) *cexpr {
		ok := len(args) == 2
		for _, a := range args {
			ok = ok && (a.k == tDate || a.k == tTimestamp || a.k == tAny)
		}
		if !ok {
			actual := ""
			for i, a := range args {
				if i > 0 {
					actual += ","
				}
				actual += typeName(a)
			}
			fail(ClassRejected, "Binder exception: Function %s did not receive correct arguments:\nActual:   (%s)\nExpected: (DATE,DATE) -> DATE\n          (TIMESTAMP,TIMESTAMP) -> TIMESTAMP\n", name, actual)
		}
		k := unify(args, unifyList)
		return nullable(k, args, func(r *runner, v []any) any {
			if c, _ := r.compareValues(v[0], v[1]); c*dir >= 0 {
				return v[0]
			}
			return v[1]
		})
	}
}
