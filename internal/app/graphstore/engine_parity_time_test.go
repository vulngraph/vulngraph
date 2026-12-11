package graphstore

import "testing"

// timeQueries pin DATE, TIMESTAMP and INTERVAL as Ladybug runs them: the
// constructors and their accepted text, calendar arithmetic, comparison and
// casts between them, date_part and date_trunc specifiers, the interval and
// timestamp text forms, and the refusals of each. Every input is fixed;
// current_date() and current_timestamp() are checked by type and bound only.
var timeQueries = []string{
	`MATCH (a:Asset) WHERE a.expires_at IS NULL OR date(a.expires_at) < date('2030-01-01') RETURN count(*)`,
	`MATCH (n:Asset {id:'lb-1'}) RETURN n.expires_at, date(n.expires_at)`,
	`RETURN [date('2024-03-15')], {d: date('2024-03-15')}`,
	`RETURN [interval('1 day'), interval('2 days')][1], size([date('2024-01-01')])`,
	`RETURN cast('2024-03-15' AS DATE), cast('2024-03-15 10:00:00' AS TIMESTAMP), cast('1 day' AS INTERVAL), cast(date('2024-03-15') AS STRING)`,
	`RETURN cast(date('2024-03-15') AS TIMESTAMP), cast(timestamp('2024-03-15 10:00:00') AS STRING), cast('2024-03-15' AS TIMESTAMP)`,
	`RETURN century(date('2024-03-15')), century(timestamp('2000-01-01 00:00:00')), century(date('0001-01-01'))`,
	`RETURN coalesce(date('2024-03-15'), timestamp('2024-03-15 10:00:00'))`,
	`RETURN date_part('day', interval('3 days 4 hours')), date_part('hour', interval('3 days 4 hours')), date_part('month', interval('14 months')), date_part('year', interval('14 months')), date_part('minute', interval('90 minutes'))`,
	`RETURN date_part('day', interval('3 days 4 hours')), date_part('hour', interval('3 days 4 hours')), date_part('nope', date('2024-03-15'))`,
	`RETURN date_part('dayofweek', date('2024-03-17')), date_part('weekday', date('2024-03-17')), date_part('w', date('2024-03-17')), date_part('dayofmonth', date('2024-03-17'))`,
	`RETURN date_part('dayofyear', date('2024-03-17'))`,
	`RETURN date_part('dow', date('2024-03-15')), date_part('doy', date('2024-03-15')), date_part('week', date('2024-03-15')), date_part('quarter', date('2024-03-15')), date_part('epoch', timestamp('2024-03-15 10:20:30'))`,
	`RETURN date_part('doy', date('2024-03-17'))`,
	`RETURN date_part('epoch', timestamp('2024-03-15 10:20:30'))`,
	`RETURN date_part('isodow', date('2024-03-17')), date_part('dow', date('2024-03-17'))`,
	`RETURN date_part('millennium', date('2024-03-15')), date_part('decade', date('2024-03-15')), date_part('century', date('2024-03-15')), date_part('minute', timestamp('2024-03-15 10:20:30')), date_part('second', timestamp('2024-03-15 10:20:30')), date_part('millisecond', timestamp('2024-03-15 10:20:30.5')), date_part('microsecond', timestamp('2024-03-15 10:20:30.5'))`,
	`RETURN date_part('millisecond', interval('2 seconds 5 ms')), date_part('second', interval('2 seconds 5 ms')), date_part('week', interval('20 days')), date_part('quarter', interval('7 months')), date_part('decade', interval('25 years'))`,
	`RETURN date_part('week', date('2024-01-01')), date_part('week', date('2023-01-01')), date_part('dayofweek', date('2023-01-01'))`,
	`RETURN date_part('year', date('2024-03-15')), date_part('month', timestamp('2024-03-15 10:20:30')), datepart('day', date('2024-03-15')), date_part('hour', timestamp('2024-03-15 10:20:30'))`,
	`RETURN date_part('year', date('2024-03-15')), date_part('YEAR', date('2024-03-15')), date_part('dayofweek', date('2024-03-15')), date_part('week', date('2024-03-15')), date_part('quarter', date('2024-03-15'))`,
	`RETURN date_part('years', date('2024-03-15')), date_part('y', date('2024-03-15')), date_part('mon', date('2024-03-15')), date_part('d', date('2024-03-15')), date_part('h', timestamp('2024-03-15 10:00:00'))`,
	`RETURN date_part('yr', date('2024-03-17')), date_part('mons', date('2024-03-17')), date_part('hr', timestamp('2024-03-17 10:00:00')), date_part('min', timestamp('2024-03-17 10:05:00')), date_part('sec', timestamp('2024-03-17 10:05:07')), date_part('msec', timestamp('2024-03-17 10:05:07.5')), date_part('usec', timestamp('2024-03-17 10:05:07.5'))`,
	`RETURN date_trunc('decade', date('2024-03-15')), date_trunc('century', date('2024-03-15')), date_trunc('millennium', date('2024-03-15')), date_trunc('millisecond', timestamp('2024-03-15 10:20:30.123456'))`,
	`RETURN date_trunc('hour', date('2024-03-15'))`,
	`RETURN date_trunc('month', date('2024-03-15')), date_trunc('hour', timestamp('2024-03-15 10:20:30')), datetrunc('year', date('2024-03-15'))`,
	`RETURN date_trunc('nope', date('2024-03-17'))`,
	`RETURN date_trunc('week', date('2024-03-15')), date_trunc('quarter', date('2024-05-15')), date_trunc('day', timestamp('2024-03-15 10:20:30')), date_trunc('minute', timestamp('2024-03-15 10:20:30')), date_trunc('second', timestamp('2024-03-15 10:20:30.5'))`,
	`RETURN date_trunc('week', timestamp('2024-03-17 10:00:00')), date_trunc('month', timestamp('2024-03-17 10:00:00')), date_trunc('year', timestamp('2024-03-17 10:00:00'))`,
	`RETURN date(' 2024-03-05 ')`,
	`RETURN date('-0001-01-01')`,
	`RETURN date('2024-01-31') + interval('1 month'), date('2024-03-31') - interval('1 month'), date('2024-03-15') + interval('25 hours')`,
	`RETURN date('2024-02-30')`,
	`RETURN date('2024-03-15') - interval('1 day 12 hours'), timestamp('2024-03-15 10:00:00') - interval('1 month')`,
	`RETURN date('2024-03-15') - interval('1 day'), date('2024-03-15') - timestamp('2024-03-14 00:00:00')`,
	`RETURN date('2024-03-15') + 1 = date('2024-03-16')`,
	`RETURN date('2024-03-15') + 1, date('2024-03-15') - 1, date('2024-03-15') - date('2024-03-01')`,
	`RETURN date('2024-03-15') + interval('1 day') = date('2024-03-16'), date('2024-03-15') < '2024-04-01', '2024-04-01' > date('2024-03-15')`,
	`RETURN date('2024-03-15') + interval('1 month'), timestamp('2024-03-15 10:00:00') + interval('90 minutes'), timestamp('2024-03-15 10:00:00') - timestamp('2024-03-14 09:00:00')`,
	`RETURN date('2024-03-15') < date('2024-04-01'), date('2024-03-15') = date('2024-03-15'), timestamp('2024-03-15 00:00:00') > date('2024-03-14')`,
	`RETURN date('2024-03-15') = '2024-03-15', date('2024-03-15') < '2024-04-01'`,
	`RETURN date('2024-03-15') = 'x'`,
	`RETURN date('2024-03-15') = 1`,
	`RETURN date('2024-03-15') > timestamp('2024-03-14 12:00:00'), date('2024-03-15') = timestamp('2024-03-15 00:00:00'), interval('1 day') > interval('23 hours'), interval('30 days') = interval('1 month')`,
	`RETURN date('2024-03-15') IN [date('2024-03-15')], [date('2024-03-15'), timestamp('2024-03-15 01:00:00')]`,
	`RETURN date('2024-03-15') STARTS WITH '2024', date('2024-03-15') CONTAINS '03'`,
	`RETURN date('2024-03-15'), timestamp('2024-03-15 10:20:30'), timestamp('2024-03-15T10:20:30.123456Z')`,
	`RETURN date('2024-03-15T10:00:00')`,
	`RETURN date('2024-3-5')`,
	`RETURN date('2024-3-5'), date('2024/03/05'), timestamp('2024-03-15'), timestamp('2024-03-15 10:20'), timestamp('2024-03-15 10:20:30+02:00')`,
	`RETURN date('2024/03/05')`,
	`RETURN date('20240305')`,
	`RETURN date('nope')`,
	`RETURN date(1)`,
	`RETURN date(null) + 1, date('2024-03-15') + null, interval(null), date_part(null, date('2024-03-15'))`,
	`RETURN date(null), timestamp(null), date_part('year', null)`,
	`RETURN dayname(date('2024-03-15')) + '!', upper(monthname(date('2024-03-15'))), size(to_string(date('2024-03-15')))`,
	`RETURN dayname(timestamp('2024-03-15 10:00:00')), monthname(timestamp('2024-03-15 10:00:00')), last_day(timestamp('2024-02-10 10:00:00'))`,
	`RETURN epoch_ms(0), to_epoch_ms(timestamp('1970-01-01 00:00:01')), to_epoch_ms(date('2024-03-15'))`,
	`RETURN epoch_ms(1700000000000), to_epoch_ms(timestamp('2024-03-15 10:20:30')), century(timestamp('2024-03-15 10:20:30'))`,
	`RETURN greatest(date('2024-03-15'), date('2024-01-01')), least(timestamp('2024-03-15 00:00:00'), timestamp('2024-01-01 00:00:00')), greatest(date('2024-03-15'), timestamp('2024-01-01 00:00:00'))`,
	`RETURN interval('-1 day')`,
	`RETURN interval('1 day') - interval('2 hours'), interval('1 month') + interval('1 day'), interval('1 day') + date('2024-03-15'), 1 + date('2024-03-15')`,
	`RETURN interval('1 DAY'), interval('1day'), interval(' 1 day ')`,
	`RETURN interval('1 day'), interval('2 hours 3 minutes'), interval('1 year 2 months'), duration('3 days')`,
	`RETURN interval('1 decade'), interval('1 century'), interval('2 years')`,
	`RETURN interval('1 week')`,
	`RETURN interval('1 week'), interval('1y 2mon 3d 4h 5m 6s'), interval('P1D'), interval('-1 day'), interval('1.5 days'), interval('10 seconds 500 milliseconds'), interval('30 us')`,
	`RETURN interval('1.5 days')`,
	`RETURN interval('1.5 months'), interval('1.5 hours'), interval('2 weeks 1 day'), interval('1 hour 30')`,
	`RETURN interval('10 seconds 500 milliseconds')`,
	`RETURN interval('10:00'), interval('1:2:3'), interval('1 days 1 days')`,
	`RETURN interval('1y 2mon 3d 4h 5m 6s')`,
	`RETURN interval('3 days 04:05:06')`,
	`RETURN interval('30 us'), interval('30 microseconds'), interval('2 ms')`,
	`RETURN interval('nope')`,
	`RETURN last_day(date('2023-02-10')), last_day(date('2024-12-05'))`,
	`RETURN make_date(2024, 13, 1)`,
	`RETURN make_date(2024, 2, 30)`,
	`RETURN make_date(2024, 3, 15), dayname(date('2024-03-15')), monthname(date('2024-03-15')), last_day(date('2024-02-10'))`,
	`RETURN timestamp('2024-01-31 10:00:00') + interval('1 month 1 day 1 hour'), timestamp('2024-03-15 10:00:00') - timestamp('2024-03-14 09:00:00.5')`,
	`RETURN timestamp('2024-03-15 10:00:00') > '2024-03-15 09:00:00'`,
	`RETURN timestamp('2024-03-15 10:20:30 UTC')`,
	`RETURN timestamp('2024-03-15 10:20:30.1234567')`,
	`RETURN timestamp('2024-03-15 10:20:30.5')`,
	`RETURN timestamp('2024-03-15 10:20')`,
	`RETURN timestamp('2024-03-15')`,
	`RETURN timestamp('2024-03-15T10:20:30')`,
	`RETURN timestamp('2024-3-5 1:2:3')`,
	`RETURN timestamp('nope')`,
	`RETURN timestamp(date('2024-03-15'))`,
	`RETURN to_date('2024-03-15'), to_timestamp(1700000000), to_interval('1 day')`,
	`RETURN to_days(3), to_hours(2), to_minutes(5), to_seconds(10), to_years(1), to_months(2), to_milliseconds(5), to_microseconds(7)`,
	`RETURN to_epoch_ms(timestamp('1969-12-31 23:59:59'))`,
	`RETURN to_string(date('2024-03-15')), to_string(timestamp('2024-03-15 10:20:30')), to_string(interval('1 day 2 hours'))`,
	`RETURN to_string(interval('1 year 2 months 3 days 04:05:06.5')), to_string(interval('-1 day')), to_string(interval('0 days')), to_string(interval('36 hours')), to_string(interval('1 month'))`,
	`RETURN to_string(interval('1 year 2 months 3 days 04:05:06.5')), to_string(interval('0 days')), to_string(interval('36 hours')), to_string(interval('1 month')), to_string(interval('2 years')), to_string(interval('1 day')), to_string(interval('3 days')), to_string(interval('90 seconds')), to_string(interval('1 us'))`,
	`RETURN to_string(timestamp('2024-03-15 10:20:30.123456')), to_string(timestamp('2024-03-15 00:00:00')), to_string(date('0001-01-01')), to_string(timestamp('2024-03-15 10:20:30.120'))`,
	`RETURN to_timestamp(1.5), to_timestamp(0)`,
	`RETURN to_years(1), to_months(14), to_hours(25)`,
	`RETURN typeof(interval('1 day')), typeof(date('2024-01-01') - date('2023-01-01')), typeof(timestamp('2024-01-01 00:00:00') - timestamp('2023-01-01 00:00:00'))`,
	`RETURN upper(date('2024-03-15')), size(date('2024-03-15'))`,
	`UNWIND [date('2024-03-15'), date('2024-01-01')] AS d RETURN d ORDER BY d`,
	`UNWIND [date('2024-03-15'), date('2024-01-01')] AS d RETURN min(d), max(d), count(DISTINCT d), collect(d)`,
	`UNWIND [date('2024-03-15'), null] AS d RETURN d IS NULL, d`,
	`UNWIND [interval('1 day'), interval('2 days')] AS d RETURN min(d)`,
	`RETURN typeof(current_date()), typeof(current_timestamp()), current_date() >= date('2026-01-01'), current_timestamp() > timestamp('2026-01-01 00:00:00')`,
}

func TestEngineParity_Time(t *testing.T) {
	assets, edges, sigs := parityFixture()
	engs := openParityEngines(t, assets, edges, sigs)
	for _, q := range timeQueries {
		a := runParityQuery(engs[0], q, nil, true)
		b := runParityQuery(engs[1], q, nil, true)
		if diff := compareParity(q, a, b); diff != "" {
			t.Errorf("%s\n%s", q, diff)
		}
	}
}

// TestEngineParity_TimestampOffsetDeviation pins a deliberate deviation.
// Ladybug parses a TIMESTAMP's UTC offset and then ignores it, so
// '2024-03-15 10:20:30+02:00' is the instant 10:20:30 UTC. The native engine
// applies the offset (08:20:30 UTC). Both accept the same text.
func TestEngineParity_TimestampOffsetDeviation(t *testing.T) {
	assets, edges, sigs := parityFixture()
	engs := openParityEngines(t, assets, edges, sigs)
	q := "RETURN to_string(timestamp('2024-03-15 10:20:30+02:00')), to_string(timestamp('2024-03-15 10:20:30-0130'))"
	for i, want := range []string{
		`"2024-03-15 10:20:30" | "2024-03-15 10:20:30"`,
		`"2024-03-15 08:20:30" | "2024-03-15 11:50:30"`,
	} {
		res := runParityQuery(engs[i], q, nil, true)
		if res.class != "ok" || len(res.rows) != 1 || res.rows[0] != want {
			t.Errorf("%s: got %s %v, want %s", parityEngines[i].name, res.class, res.rows, want)
		}
	}
}
