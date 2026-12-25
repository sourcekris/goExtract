package archtime

import "time"

var cpmEpoch = time.Date(1977, 12, 31, 0, 0, 0, 0, time.UTC)

// FromDOS converts a packed 32-bit MS-DOS date/time value (date in upper 16 bits,
// time in lower 16 bits) into a UTC time.Time. Returns zero time if unset or invalid.
func FromDOS(packed uint32) time.Time {
	if packed == 0 {
		return time.Time{}
	}
	return FromDOSParts(uint16(packed>>16), uint16(packed&0xFFFF))
}

// FromDOSParts converts separate 16-bit MS-DOS date and time fields into UTC time.Time.
func FromDOSParts(dosDate, dosTime uint16) time.Time {
	if dosDate == 0 && dosTime == 0 {
		return time.Time{}
	}
	year := int((dosDate>>9)&0x7F) + 1980
	month := time.Month((dosDate >> 5) & 0x0F)
	day := int(dosDate & 0x1F)

	hour := int((dosTime >> 11) & 0x1F)
	minute := int((dosTime >> 5) & 0x3F)
	second := int(dosTime&0x1F) * 2

	if month < 1 || month > 12 || day < 1 || day > 31 || hour > 23 || minute > 59 || second > 59 {
		return time.Time{}
	}
	return time.Date(year, month, day, hour, minute, second, 0, time.UTC)
}

// FromWinFiletime converts a 64-bit Windows FILETIME (100-nanosecond intervals
// since 1601-01-01 UTC) into a UTC time.Time. Returns zero time if before Unix epoch.
func FromWinFiletime(ft int64) time.Time {
	const epochDiffTicks = 116444736000000000
	if ft <= epochDiffTicks {
		return time.Time{}
	}
	ticks := ft - epochDiffTicks
	sec := ticks / 10000000
	nsec := (ticks % 10000000) * 100
	return time.Unix(sec, nsec).UTC()
}

// FromCPM converts a CP/M day count (days since 1977-12-31) paired with an
// optional 16-bit MS-DOS time field into a UTC time.Time.
func FromCPM(days, dosTime uint16) time.Time {
	if days == 0 {
		return time.Time{}
	}
	d := cpmEpoch.AddDate(0, 0, int(days))
	if dosTime == 0 {
		return d
	}
	t := FromDOSParts(0x0021, dosTime)
	if t.IsZero() {
		return d
	}
	return time.Date(d.Year(), d.Month(), d.Day(), t.Hour(), t.Minute(), t.Second(), 0, time.UTC)
}
