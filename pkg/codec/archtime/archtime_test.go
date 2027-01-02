package archtime

import (
	"testing"
	"time"
)

func TestArchtimeDecoders(t *testing.T) {
	// MS-DOS: 2024-06-15 14:30:20
	// Date: ((2024-1980)<<9) | (6<<5) | 15 = (44<<9) | (6<<5) | 15 = 0x58CF
	// Time: (14<<11) | (30<<5) | (20/2) = 0x73CA
	dos := FromDOS((uint32(0x58CF) << 16) | 0x73CA)
	wantDOS := time.Date(2024, 6, 15, 14, 30, 20, 0, time.UTC)
	if !dos.Equal(wantDOS) {
		t.Errorf("FromDOS = %v, want %v", dos, wantDOS)
	}
	if !FromDOS(0).IsZero() {
		t.Errorf("FromDOS(0) should be zero time")
	}

	// Windows FILETIME for 2024-01-01 00:00:00 UTC
	wantWin := time.Date(2024, 1, 1, 0, 0, 0, 0, time.UTC)
	ft := wantWin.Unix()*10000000 + 116444736000000000
	if got := FromWinFiletime(ft); !got.Equal(wantWin) {
		t.Errorf("FromWinFiletime = %v, want %v", got, wantWin)
	}
	if !FromWinFiletime(0).IsZero() {
		t.Errorf("FromWinFiletime(0) should be zero time")
	}

	// CP/M date: 1 day after 1977-12-31 = 1978-01-01, time 14:30:20
	cpm := FromCPM(1, 0x73CA)
	wantCPM := time.Date(1978, 1, 1, 14, 30, 20, 0, time.UTC)
	if !cpm.Equal(wantCPM) {
		t.Errorf("FromCPM = %v, want %v", cpm, wantCPM)
	}

	// RISC OS 40-bit centisecond timestamp: 2000-01-01 00:00:00 UTC
	wantRO := time.Date(2000, 1, 1, 0, 0, 0, 0, time.UTC)
	cs := uint64(wantRO.Unix()+2208988800) * 100
	if got := FromRISCOS(0xFFF00000|uint32(cs>>32), uint32(cs)); !got.Equal(wantRO) {
		t.Errorf("FromRISCOS = %v, want %v", got, wantRO)
	}
	if !FromRISCOS(0x12345678, 0x00000001).IsZero() {
		t.Errorf("FromRISCOS without 0xFFF prefix should be zero")
	}

	// Mac 1904 HFS epoch: 1970-01-01 00:00:00 UTC = 2082844800 seconds
	if got := FromMac1904(2082844800); !got.Equal(time.Unix(0, 0).UTC()) {
		t.Errorf("FromMac1904 = %v, want 1970-01-01", got)
	}
	if !FromMac1904(0).IsZero() {
		t.Errorf("FromMac1904(0) should be zero")
	}

	// ProDOS 8 compressed date/time: 1989-07-04 14:30 and Y2K 2005-12-25 08:15
	p89 := FromProDOS((89<<9)|(7<<5)|4, (14<<8)|30)
	if want := time.Date(1989, 7, 4, 14, 30, 0, 0, time.UTC); !p89.Equal(want) {
		t.Errorf("FromProDOS(1989) = %v, want %v", p89, want)
	}
	p05 := FromProDOS((5<<9)|(12<<5)|25, (8<<8)|15)
	if want := time.Date(2005, 12, 25, 8, 15, 0, 0, time.UTC); !p05.Equal(want) {
		t.Errorf("FromProDOS(2005) = %v, want %v", p05, want)
	}
	if !FromProDOS(0, 0).IsZero() || !FromProDOS((89<<9)|(13<<5)|1, 0).IsZero() {
		t.Errorf("FromProDOS invalid dates should return zero")
	}

	// AppleSingle/AppleDouble 2000 epoch + unknown-date sentinel (-0x80000000)
	if got := FromApple2000(3600); !got.Equal(time.Date(2000, 1, 1, 1, 0, 0, 0, time.UTC)) {
		t.Errorf("FromApple2000(3600) = %v", got)
	}
	if !FromApple2000(-0x80000000).IsZero() {
		t.Errorf("FromApple2000(-0x80000000) should be zero")
	}

	// AmigaDOS DateStamp (1978-01-01 epoch): 1 day, 90 mins, 100 ticks = 1978-01-02 01:30:02 UTC
	if got := FromAmiga1978(1, 90, 100); !got.Equal(time.Date(1978, 1, 2, 1, 30, 2, 0, time.UTC)) {
		t.Errorf("FromAmiga1978 = %v, want 1978-01-02 01:30:02 UTC", got)
	}
	if !FromAmiga1978(0, 0, 0).IsZero() {
		t.Errorf("FromAmiga1978(0,0,0) should be zero")
	}
}
