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
}
