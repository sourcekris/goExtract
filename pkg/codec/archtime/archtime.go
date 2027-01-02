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

// FromRISCOS converts a RISC OS 40-bit centisecond timestamp packed into loadAddr
// (top 12 bits == 0xFFF, low 8 bits = high byte of timestamp) and execAddr (low 32 bits)
// relative to 1900-01-01 00:00:00 UTC. Returns zero time if loadAddr is not timestamped.
func FromRISCOS(loadAddr, execAddr uint32) time.Time {
	if (loadAddr & 0xFFF00000) != 0xFFF00000 {
		return time.Time{}
	}
	cs := (uint64(loadAddr&0xFF) << 32) | uint64(execAddr)
	if cs == 0 {
		return time.Time{}
	}
	const unixEpochOffsetSec = 2208988800 // 1900-01-01 to 1970-01-01 (70y + 17 leap days)
	sec := int64(cs/100) - unixEpochOffsetSec
	nsec := int64(cs%100) * 10_000_000
	return time.Unix(sec, nsec).UTC()
}

// FromMac1904 converts a classic Macintosh HFS timestamp (unsigned seconds
// since 1904-01-01 00:00:00 UTC) into a UTC time.Time. Returns zero time if 0.
func FromMac1904(macSec uint32) time.Time {
	if macSec == 0 {
		return time.Time{}
	}
	const macEpochOffsetSec = 2082844800 // 1904-01-01 to 1970-01-01 (66y + 17 leap days)
	return time.Unix(int64(macSec)-macEpochOffsetSec, 0).UTC()
}

// FromProDOS converts a ProDOS 8 compressed date and time pair (two little-endian
// 16-bit words) into a UTC time.Time. Returns zero time if unset or invalid.
// Date layout: bits 15..9 = year (0..99; <40 -> 2000+y, >=40 -> 1900+y),
// bits 8..5 = month (1..12), bits 4..0 = day (1..31).
// Time layout: low byte = minute (0..59), high byte = hour (0..23).
func FromProDOS(prodosDate, prodosTime uint16) time.Time {
	if prodosDate == 0 && prodosTime == 0 {
		return time.Time{}
	}
	y := int((prodosDate >> 9) & 0x7F)
	if y < 40 {
		y += 2000
	} else {
		y += 1900
	}
	month := time.Month((prodosDate >> 5) & 0x0F)
	day := int(prodosDate & 0x1F)
	minute := int(prodosTime & 0xFF)
	hour := int((prodosTime >> 8) & 0xFF)
	if month < 1 || month > 12 || day < 1 || day > 31 || hour > 23 || minute > 59 {
		return time.Time{}
	}
	return time.Date(y, month, day, hour, minute, 0, 0, time.UTC)
}

var appleEpoch2000 = time.Date(2000, 1, 1, 0, 0, 0, 0, time.UTC)

// FromApple2000 converts an RFC 1740 AppleSingle/AppleDouble signed 32-bit
// second offset relative to 2000-01-01 00:00:00 UTC. Returns zero time for the
// RFC 1740 unknown-date sentinel (-0x80000000).
func FromApple2000(sec int32) time.Time {
	if sec == -0x80000000 {
		return time.Time{}
	}
	return appleEpoch2000.Add(time.Duration(sec) * time.Second)
}

// FromAmiga1978 converts an AmigaDOS DateStamp (days since 1978-01-01, minutes
// past midnight, and 1/50-second ticks) into a UTC time.Time. Returns zero time
// if days == 0.
func FromAmiga1978(days, mins, ticks uint32) time.Time {
	if days == 0 {
		return time.Time{}
	}
	const amigaEpochOffsetSec = int64((6*365 + 2*366) * 86400) // 1970-01-01 to 1978-01-01
	unixSec := amigaEpochOffsetSec + int64(days)*86400 + int64(mins)*60 + int64(ticks)/50
	return time.Unix(unixSec, (int64(ticks)%50)*20_000_000).UTC()
}
