package all_test

import (
	"bytes"
	"compress/gzip"
	"compress/zlib"
	"encoding/base64"
	"encoding/binary"
	"fmt"
	"hash/adler32"
	"hash/crc32"
	"os"
	"path/filepath"
	"testing"
	"unicode/utf16"

	_ "github.com/sourcekris/goExtract/formats/all"
	"github.com/sourcekris/goExtract/internal/identify"
	"github.com/sourcekris/goExtract/internal/testutil"
	"github.com/sourcekris/goExtract/pkg/archiveutil"
	"github.com/sourcekris/goExtract/pkg/codec/crc16"
	"github.com/sourcekris/goExtract/pkg/format"
)

type goldenFixture struct {
	id           string
	data         []byte
	headerless   bool
	originalName string
	wantFiles    map[string]string
}

func buildGoldenFixtures(t *testing.T) []goldenFixture {
	t.Helper()
	return []goldenFixture{
		{
			id:           "zar",
			data:         testutil.DecodeGzipBase64(t, "H4sIAC2l2WEC/2NkU1B6xvKHudGAg4GBgZmBjSEgRA0A1UgQ4hUAAAA="),
			originalName: "mystery.bin",
			wantFiles:    map[string]string{"0": "ZAR"},
		},
		{
			id:           "cmz",
			data:         testutil.DecodeGzipBase64(t, "H4sIAOBW2mEC/3POSazkYGBgYAbieRIMJYwMTAwGDGxtJhe5frADABV2zPMdAAAA"),
			originalName: "mystery.bin",
			wantFiles:    map[string]string{"0": "CMZ"},
		},
		{
			id:           "nsk",
			data:         testutil.DecodeGzipBase64(t, "H4sIABnc1mEC//ML9uZgYGBQcNipFsIMZDAaMLDN8Ynk+sEOAEadnJUaAAAA"),
			originalName: "mystery.bin",
			wantFiles:    map[string]string{"0": "NSK"},
		},
		{
			id:           "tsc",
			data:         testutil.DecodeGzipBase64(t, "H4sIABtg2mEC/0uNFe7hYGRmYGQAAiFuBgjQDHGsZGBgNGBgYFvhI/lpCWfIAXsAJvBWUCoAAAA="),
			originalName: "mystery.bin",
			wantFiles:    map[string]string{"0": "TSCOMP"},
		},
		{
			id:           "asd",
			data:         testutil.DecodeGzipBase64(t, "H4sIAIjf0mEC/3MMdjEwlGJkYDRgZmBg+L3VLq9oi3LIkkYRBsdgFwDdA9LHHQAAAA=="),
			originalName: "mystery.bin",
			wantFiles:    map[string]string{"0": "ASD"},
		},
		{
			id:           "bsa",
			data:         testutil.DecodeGzipBase64(t, "H4sIAMvp0mEC/xNnWMfAzMAAxlm7lEOuMYAAowGDU7AjA8PKo6szGAoAndd3iSQAAAA="),
			originalName: "mystery.bin",
			wantFiles:    map[string]string{"0": "BSA"},
		},
		{
			id:           "acb",
			data:         testutil.DecodeGzipBase64(t, "H4sIAACF0WEAA+Nq4GDosSx+OvP57Ps8j/mCX3MBABFWmRcSAAAA"),
			originalName: "mystery.bin",
			wantFiles:    map[string]string{"0": "ACB" + string(bytes.Repeat([]byte{'A'}, 257))},
		},
		{
			id:           "ain",
			data:         testutil.DecodeGzipBase64(t, "H4sIAFGh0WEAA1MUYgADRgar/UohmkBWvAgDQ1a4jAqLg64P38ZPDSwNL+b8+c94zUVAqOE2x4mMDomVmz/y/girETt38yWLxs9bZUdP8ce8fqD5zlzhfz0APVvWJFAAAAA="),
			originalName: "mystery.bin",
			wantFiles:    map[string]string{"0": "AIN"},
		},
		{
			id:           "amg",
			data:         testutil.DecodeGzipBase64(t, "H4sIAJJT0WEAA1trpsQAA1NkNIEkMxC7TFYKUWBgcPR1ZzBgQAHMIEEAL2bLuTUAAAA="),
			originalName: "mystery.bin",
			wantFiles:    map[string]string{"0": "AMG"},
		},
		{
			id:           "ar7",
			data:         testutil.DecodeGzipBase64(t, "H4sIAFmj0WEAA9NxDDJXSNXNTczMSUzKSVVILErOyCxLtVIw0EssMuflUrRTqlMMVHJTclIMUQxUVFdUAUMYDYMuiqpAGKIYoFQDZINEUsuiebmA+lV4uQDvA252ZAAAAA=="),
			originalName: "mystery.bin",
			wantFiles:    map[string]string{"0": "AR7"},
		},
		{
			id:           "arg",
			data:         testutil.DecodeGzipBase64(t, "H4sIADKm0WEAA2MwYEACIUzKIcxAGoQdg9wZAaxjSuEeAAAA"),
			originalName: "mystery.bin",
			wantFiles:    map[string]string{"0": "ARG"},
		},
		{
			id:           "arh",
			data:         testutil.DecodeGzipBase64(t, "H4sIAMib2WEC/+Ni5PRPLgkuLOVkrCxLLapkyC1iZAADFkM9AyMQg5EbSHACcTenZgijAQMC/A8ODHUM9nAMYvQAAEJjCNlIAAAA"),
			originalName: "mystery.bin",
			wantFiles:    map[string]string{"0": "SQUASHARH"},
		},
		{
			id:           "arhangel",
			data:         testutil.DecodeGzipBase64(t, "H4sIAC+n0WEAA/NxZ2Rg4GCA4DNye/1uMymHMBgwKDA4Bnk4+rm7+gAA7tqjviIAAAA="),
			originalName: "mystery.bin",
			wantFiles:    map[string]string{"0": "ARHANGEL"},
		},
		{
			id:           "arq",
			data:         testutil.DecodeGzipBase64(t, "H4sIABXV0mEC/0sPZ2E0EmJkMBDZdjmxoZEBCJihODDhhxQjAxMDFDgGBaaDFTMwEFQLAH6cfdFWAAAA"),
			originalName: "mystery.bin",
			wantFiles:    map[string]string{"0": "ARQ"},
		},
		{
			id:           "blink",
			data:         testutil.DecodeGzipBase64(t, "H4sIAOHo0mEC/3PKyczLVkiqVHDRC9EL1mP4z2DAgAQUWIGEcsi7nQysDE4+nn7eABNVH0AwAAAA"),
			originalName: "mystery.bin",
			wantFiles:    map[string]string{"0": "BLINK"},
		},
		{
			id:           "eri",
			data:         testutil.DecodeGzipBase64(t, "H4sIAB001GEC/zNQQADRbSohzAwMDPJA/MTW6ZVrkCcA7jFaTR8AAAA="),
			originalName: "mystery.bin",
			wantFiles:    map[string]string{"0": "ERI"},
		},
		{
			id:           "esp",
			data:         testutil.DecodeGzipBase64(t, "H4sIAHs11GEC/wE7AMT/RVNQPhYAGwAAAJtfbQt2lZVxonhgS5agkbREn18FSZdmeHsn8Wb7TmOpR45vbgruvvr5QMDFpkCblkTf5omoOwAAAA=="),
			originalName: "mystery.bin",
			wantFiles:    map[string]string{"0": "ESP"},
		},
		{
			id:           "hap",
			data:         testutil.DecodeGzipBase64(t, "H4sIADV/1WEC/5to7OHGgAB9GV7hzEh8BoU1m1RDQCIGyKKiHo4BAP8fW8c6AAAA"),
			originalName: "mystery.bin",
			wantFiles:    map[string]string{"0": "HAP"},
		},
		{
			id:           "hyp",
			data:         testutil.DecodeGzipBase64(t, "H4sIANuB1WEC/5MKDlFjZmBgAGHRLaohLiwMDAqMBh6RAQDLJ+UsGgAAAA=="),
			originalName: "mystery.bin",
			wantFiles:    map[string]string{"0": "HYP"},
		},
		{
			id:           "jar",
			data:         testutil.DecodeGzipBase64(t, "H4sIAC6G1WEC//NyDHIOZmBgYGaAgP9AwIAGDBjoA9iBeAKnBRsjkOaZOYMJRMe/U26JYA8AAPisnD+nAAAA"),
			originalName: "mystery.bin",
			wantFiles:    map[string]string{"0": "JARCS"},
		},
		{
			id:           "jrc",
			data:         testutil.DecodeGzipBase64(t, "H4sIAH6J1WEC//MKSs7ILEs1NJBhYGAIqsm6lsgMZBhw+XkFOQMACEhvSxwAAAA="),
			originalName: "mystery.bin",
			wantFiles:    map[string]string{"0": "JRC"},
		},
		{
			id:           "lim",
			data:         testutil.DecodeGzipBase64(t, "H4sIAAAAAAAEAPPxleJgEBJgaLjIysCg/FGagYGBa7JaiAIDA5APxhe0DnUYMPh4+nqGCP8ACgAAPkf+4DIAAAA="),
			originalName: "mystery.bin",
			wantFiles:    map[string]string{"0": "LIMIT"},
		},
		{
			id:           "micrognosis",
			data:         testutil.DecodeGzipBase64(t, "H4sIAAAAAAAEANs0TTcxw0CXh4GBgZsBAhQYGQ1ibRUYGP7/V2IYjGBZp5Lc0uUvby2+arOHAQDS+amywQAAAA=="),
			originalName: "mystery.bin",
			wantFiles:    map[string]string{"0": "MICRONOGSIS"},
		},
		{
			id:           "mpc",
			data:         testutil.DecodeGzipBase64(t, "H4sIAAAAAAAEAPMNMJZiAIIjq9VCUquU7ZiBbBBmZDDwDXCWZmKSAgAt0jR7IgAAAA=="),
			originalName: "mystery.bin",
			wantFiles:    map[string]string{"0": "MPC"},
		},
		{
			id:           "paq",
			data:         testutil.DecodeGzipBase64(t, "H4sIAAAAAAAEAFtgoauu1rN9HwMU2AExI4jBaMCAAGxQ/PTZkRsKYJH3GYK+td4ARZSJ2j4AAAA="),
			originalName: "mystery.bin",
			wantFiles:    map[string]string{"0": "OPAQUE"},
		},
		{
			id:           "rax",
			data:         testutil.DecodeGzipBase64(t, "H4sIAAAAAAAEAAv1cXXiYgCClEcMzAyM0l0tGiHMQK4SEPu1rJYxAHEYC5sYOhgZGP8DAL+kWEkuAAAA"),
			originalName: "mystery.bin",
			wantFiles:    map[string]string{"0": "RAX"},
		},
		{
			id:           "rkv",
			data:         testutil.DecodeGzipBase64(t, "H4sIAAAAAAAEAGM5wD7l0Q8ZlgPsDE0NrarWd2r22r5t+RB6+BXrhjDhaWl9GexVx5vX7DQMimMAAnYQwcAIJicJBnkDAF1XRlg/AAAA"),
			originalName: "mystery.bin",
			wantFiles:    map[string]string{"0": "RKV"},
		},
		{
			id:           "sky",
			data:         testutil.DecodeGzipBase64(t, "H4sIAAAAAAAEANvjIMDAyMDMAAJTZDSBJIgtwqkZosDAEOwdyWDAgAKYQYIAxwNiCzUAAAA="),
			originalName: "mystery.bin",
			wantFiles:    map[string]string{"0": "SKY"},
		},
		{
			id:           "sqz",
			data:         testutil.DecodeGzipBase64(t, "H4sIAAAAAAAEAPPwCQ6MMmRgFvnFwMHAAMa+DEohCr+eqpbHGAQHhrq6RnmGMLMyeIAUMgAAnELYqi8AAAA="),
			originalName: "mystery.bin",
			wantFiles:    map[string]string{"0": "SQUEEZIT"},
		},
		{
			id:           "x",
			data:         testutil.DecodeGzipBase64(t, "H4sIAAAAAAAEAIswtHn6gnvm0dQkEGZiYGJgZNAMYVBgMIgwBAAxSLIrHAAAAA=="),
			originalName: "mystery.bin",
			wantFiles:    map[string]string{"0": "X1"},
		},
		{
			id:           "xie",
			data:         testutil.DecodeGzipBase64(t, "H4sIAAAAAAAEAPMN5mNiZWBgAGFGAwYE8I0I9nQFAK8Bp9oeAAAA"),
			originalName: "mystery.bin",
			wantFiles:    map[string]string{"0": "MXSIE"},
		},
		{
			id:           "yac",
			data:         testutil.DecodeGzipBase64(t, "H4sIAAAAAAAEAEv478WQwMDAwMgwE0hEOjOA2Y/lgZTCB34GXICRIV9AM0SBgRnInt8FEjHYecC+4BD7sgZuHW5xCzsuhoY1ifUMDAAiqdhKYAAAAA=="),
			originalName: "mystery.bin",
			wantFiles:    map[string]string{"0": "YAC"},
		},
		{
			id:           "zet",
			data:         testutil.DecodeGzipBase64(t, "H4sIAAAAAAAEAPOPuiuUxsMABCkMjCCKwT/qAY/2VAYo+5Fc1TJ+IIuR4WZMUj0Dg2ZIkaACAzNQxAAo+5DHgokByGNmiHIN8Y+6x5ZRAwC8F9IAUQAAAA=="),
			originalName: "mystery.bin",
			wantFiles:    map[string]string{"0": "ZET"},
		},
		{
			id:           "zpk",
			data:         testutil.DecodeGzipBase64(t, "H4sIAAAAAAAEAGOMCvBmZPjTfSuRkcGAAQmoC2mGMANpfiCOUUGWAYkysGh4qm4zc5rBeIKRAQCwv2oFRAAAAA=="),
			originalName: "mystery.bin",
			wantFiles:    map[string]string{"0": "ZPK"},
		},
		{
			id:           "pft",
			data:         testutil.DecodeGzipBase64(t, "H4sIAO8+2GEC/2MIYBD5y/SXiZGL0YCNgYFBI+QP0/Fjt1QZREC8AEdnb9cgOQYA65kXZiYAAAA="),
			originalName: "mystery.bin",
			wantFiles:    map[string]string{"0": "PACKER"},
		},
		{
			id:           "caz",
			data:         testutil.DecodeGzipBase64(t, "H4sIAIUd1GEC/3N2jPIMYFFQULAwNTRTMFQwYTCxZGAwYDE2NjIwUzBSMFcwNDMxNLI0NDS2xME0VzBgcAYZExEAAIXLYrROAAAA"),
			originalName: "mystery.bin",
			wantFiles:    map[string]string{"0": "CAZIPXP"},
		},
		{
			id:           "lzz",
			data:         testutil.DecodeGzipBase64(t, "H4sIAOUf1GEC/+NIdM7ITE3zVWZgYGZgYGAB4nOrVEIUgHTTAm1fRgMGCIAzBhKw0MDM6wkOsQCKPPdsBQEAAA=="),
			originalName: "mystery.bin",
			wantFiles:    map[string]string{"0": "LZ"},
		},
		{
			id:           "lza",
			data:         testutil.DecodeGzipBase64(t, "H4sIAHgf1GEC/+Nh4XXOSPOJijdiZWNhgANGIGaGYhDb+/6GAgY0wMLCysj0cd3//zCBOf/////3/f9/nn///z/48/9/zR+IHM9/PgElNxczMSe+hnYGDMBoAGPBbJyySiVEAUjnZfodZwRZz2TiE+VIA/sBjQBDoP4AAAA="),
			originalName: "mystery.bin",
			wantFiles:    map[string]string{"0": "LZA"},
		},
		{
			id:           "imp",
			data:         testutil.DecodeGzipBase64(t, "H4sIAEeD1WEC//P0DeDyZGBgYGRAgFIglmdABbx7PH0DfDwYCpgYjBgYmME6ohQsFBgMgOIP+betA1IurgwfWRh8GBQ4MgQZGAJqDRvW3ypn+qfF//D2q30uDg1bxYKm5n9ilWYGABK7H3h1AAAA"),
			originalName: "mystery.bin",
			wantFiles:    map[string]string{"0": "IMP"},
		},
		{
			id:           "sqx",
			data:         testutil.DecodeGzipBase64(t, "H4sIAPhp0GEAAwvYEMTAIMmgW1xYocvNgATcV7gwsOqAWCIiTJFvj9xQADIXcSqFyABpTjAuyS2Iyc3PjzFIYwEJMDiwAolHMglWv1/c51g2xcyZgUHd2047mIGBnQEAYXdFnmgAAAA="),
			originalName: "mystery.bin",
			wantFiles:    map[string]string{"tmp/moo/0": "SQXSQUEEZ"},
		},
		{
			id:           "uha",
			data:         testutil.DecodeGzipBase64(t, "H4sIAHv/HGUC/wFKALX/VUhBBuJIsK//CSshL0NTaH+Qs9DvETNYfKjTCC9gnMj/wzQ8Au/6ABPmCcoUWQAzVwwVcdZCldmUg1lxlRnjr8cpbqY8CUYVA+oqivCVSgAAAA=="),
			originalName: "mystery.bin",
			wantFiles:    map[string]string{"0": "UHA"},
		},
		{
			id:           "uc",
			data:         testutil.DecodeGzipBase64(t, "H4sIAK2d2WEC/wt1NpJKYWBgsDiyiZGBEcgwBuJfBxhOM5xgYDiwod6+4R6Dw8Klr+xuWL1h/P5YYAEDGDCD1R7aqMvFfHF1isKkY9KnbZ8bs6ZW8vSmmvB0PutsMhP+apEWc8x688c5nO0bTSZJsk1lfZ+u4BCKbCEAXwZkzX4AAAA="),
			originalName: "mystery.bin",
			wantFiles:    map[string]string{"0": "UC"},
		},
		{
			id:           "gsarc",
			data:         testutil.DecodeGzipBase64(t, "H4sIAM0E2WEC/5NiMmCwEXMr4mBgYBARFQZRGiFtxV//gFjuwY5BzgGO3lIM/5gYGUDgHwMA3KdOsDEAAAA="),
			originalName: "mystery.bin",
			wantFiles:    map[string]string{"0": "GSARCPAK"},
		},
		{
			id:           "lhark",
			data:         testutil.DecodeGzipBase64(t, "H4sIAP2X1mEC/5NapZuTYaDLysDAAMI5k9RCFBgZDbR1FRgYfDwcg7wZAGxWh3IiAAAA"),
			originalName: "mystery.bin",
			wantFiles:    map[string]string{"0": "LHARK"},
		},
		{
			id:           "mar",
			data:         testutil.DecodeGzipBase64(t, "H4sIAO681mEC//N1LDJgEGdgYOBhYDQAUsyMDIz7GB4CWQwNjFyuSgxK0RkcNg4A8H4H8ScAAAA="),
			originalName: "mystery.bin",
			wantFiles:    map[string]string{"0": "MAR"},
		},
		{
			id:           "mw",
			headerless:   true,
			data:         testutil.DecodeGzipBase64(t, "H4sIAE5Y0GEAA/Nd59MZtNRDUNeVAQDGhD51CwAAAA=="),
			originalName: "sample.mw",
			wantFiles:    map[string]string{"sample": "MWSQUEEZE"},
		},
		{
			id:           "lbr",
			data:         testutil.DecodeGzipBase64(t, "H4sIABZ70mEAA2NQQAAGBkaGq29P2Z2yS6xOrGaAAAOEPCNQ/l8WTL4WLP0fRT8mICTv4xQkNZAAAFP6BcgAAQAA"),
			originalName: "mystery.bin",
			wantFiles:    map[string]string{"0": "LBR"},
		},
		{
			id:           "lzw",
			headerless:   true,
			data:         testutil.DecodeGzipBase64(t, "H4sIAE/50GEAAzMs2x1vcMT2cxQA0EREqgkAAAA="),
			originalName: "sample.lzw",
			wantFiles:    map[string]string{"sample": "LZWCOM"},
		},
		{
			id:           "egg",
			data:         testutil.DecodeGzipBase64(t, "H4sIAEpYzGEAA3N1d3dkYFz2+JIpAxAoNT3ieDyhlQvEZmaAgDUTgXxGBgPuqW06DJwMDA/eLU//c50RrFaYZysTIytIJSsQn5g94R5ItLi0nB0sDQDqidt+XQAAAA=="),
			originalName: "mystery.bin",
			wantFiles:    map[string]string{"0": "EGG"},
		},
		{
			id:           "kgb",
			data:         testutil.DecodeGzipBase64(t, "H4sIAHITy2EAA/N2d4pPLErOUNC15OUy5jTg5ZLiYThw5MQpAMfXNfEZAAAA"),
			originalName: "mystery.bin",
			wantFiles:    map[string]string{"0": "KGB"},
		},
		{
			id:           "alz",
			data:         testutil.DecodeGzipBase64(t, "H4sIAPdRzGEAA3P0iWLkYmBgcALSjAwKrXJzgxUYmBj253dEsjOwMhgUf+n8xMPA4AyUZoACIJsJAPUf+dQ3AAAA"),
			originalName: "mystery.bin",
			wantFiles:    map[string]string{"0": "ALZIP"},
		},
		{
			id:           "cpz",
			data:         testutil.DecodeGzipBase64(t, "H4sIAHFIzWEAA2NkYGB4bXh5rin/jD0GDBsYPq0TeeSznmH2wV+xTMxAORCeF7yu2TkgCgC/LQRMKwAAAA=="),
			originalName: "mystery.bin",
			wantFiles:    map[string]string{"0": "CPZ"},
		},
		{
			id:           "squeeze",
			data:         testutil.DecodeGzipBase64(t, "H4sIAA35z2EAAwEtANL/dv9sDjAACAACAAEAuv8DAAcABQAEAAYArv+l/6r/hv+s/2//5f///jeqDW8CgUsVES0AAAA="),
			originalName: "mystery.bin",
			wantFiles:    map[string]string{"0": "SQUEEZE" + string(bytes.Repeat([]byte{0x1a}, 121))},
		},
		{
			id:           "mdcd",
			data:         testutil.DecodeGzipBase64(t, "H4sIAH/C1mEC//N1yU3hYqxiwAAsUKzAMH2VWsiKY4wGCgjA7GoVo0Ah8HVxdgEAU4OKrX4AAAA="),
			originalName: "mystery.bin",
			wantFiles:    map[string]string{"0": "MDCD"},
		},
		{
			id:           "zoo",
			data:         testutil.DecodeGzipBase64(t, "H4sIAEInzWEAA4vy91cw0jM0UHAsSs7ILEvVk2JguLP8yF8tBgaGa////2diYGQAA2aQKBNDCZBZCMTzgjWLQ68zgySAGKoGCAwYkAAXQ73gHwTXQVNZgyHK3x9iEqngTzMAsiZHV6wAAAA="),
			originalName: "mystery.bin",
			wantFiles:    map[string]string{"0": "ZOO"},
		},
		{
			id:           "dwc",
			data:         testutil.DecodeGzipBase64(t, "H4sIAD8w1GEC/3MJdzZgQALMQJxnfTWRGcpnYmCwvyLNoISsBqyAEUi7hDsDANNt0XZAAAAA"),
			originalName: "mystery.bin",
			wantFiles:    map[string]string{"0": "DWC"},
		},
		{
			id:           "lzs",
			data:         testutil.DecodeGzipBase64(t, "H4sIABGW1mEC/xN31M2pMtFlZmBgAOG0iWohCgyMBru9fKKCGQAqQkHxHQAAAA=="),
			originalName: "mystery.bin",
			wantFiles:    map[string]string{"0": "LZS"},
		},
		{
			id:           "sar",
			data:         testutil.DecodeGzipBase64(t, "H4sIAF8q2WEC/5NeoeDjYaDAzMDAAMIgoMDIZKDnuEeBgSHYMYgBAMOijNEhAAAA"),
			originalName: "mystery.bin",
			wantFiles:    map[string]string{"0": "SAR"},
		},
		{
			id:           "put",
			data:         testutil.DecodeGzipBase64(t, "H4sIACYP2WEC/5MO0c2JMtBlZmBgAOGuSo0QBQZWA72QiBC7fQGhIQzMGgC5wa6ZIwAAAA=="),
			originalName: "mystery.bin",
			wantFiles:    map[string]string{"0.TXT": "PUT"},
		},
		{
			id:           "car",
			data:         testutil.DecodeGzipBase64(t, "H4sIAH0b1GEC/5NS0s3JMNBlZmBgAGFGA4dKBYaSFSohCgwMzo5BDACDitVrIAAAAA=="),
			originalName: "mystery.bin",
			wantFiles:    map[string]string{"0": "CAR"},
		},
		{
			id:           "arx",
			data:         testutil.DecodeGzipBase64(t, "H4sIAL/X0mEC/xNn0M3JMNRlAAFmIPbeoByiwMBowOAYFMEQFJGTYaALFkeWywEAyBWAYzUAAAA="),
			originalName: "mystery.bin",
			wantFiles:    map[string]string{"0": "ARX"},
		},
		{
			id:           "cru",
			data:         testutil.DecodeGzipBase64(t, "H4sIAPRXzWEAA3MOCg32UCgz1LPgkmIoWRDOwMDEwMCgAMTOQaFAxKAQ3TMvmBnIN9ALiQhhWH1BWameAaRkXR9E3BAsDgMABPACV1AAAAA="),
			originalName: "mystery.bin",
			wantFiles:    map[string]string{"0.TXT": "CRU", "1.TXT": "CRU"},
		},
		{
			id:           "crunch",
			data:         testutil.DecodeGzipBase64(t, "H4sIAJv8z2EAAyv7Z6CnoKDAAESMilO6ljySVGCYYOvAcJgRAO0q5aQaAAAA"),
			originalName: "mystery.bin",
			wantFiles:    map[string]string{"0": "CRUNCH" + string(bytes.Repeat([]byte{0x00}, 122))},
		},
		{
			id:           "crlzh",
			data:         testutil.DecodeGzipBase64(t, "H4sIAJv8z2EAAyv7a6CnoKDAAESsz75b3fObNnkWYw1jfZkGIx8A2v7FOxwAAAA="),
			originalName: "mystery.bin",
			wantFiles:    map[string]string{"0": "CRLZH" + string(bytes.Repeat([]byte{0x1a}, 123))},
		},
		{
			id:           "pma",
			data:         testutil.DecodeGzipBase64(t, "H4sIAA35z2EAA5NYqFuQa6QryMDA0MAAAQoMTAZ6MaffLBACc3cwKBRk8mY/YWAAAGlwX0gsAAAA"),
			originalName: "mystery.bin",
			wantFiles:    map[string]string{"0": "PMARC" + string(bytes.Repeat([]byte{0x1a}, 123))},
		},
		{
			id:           "lzx",
			data:         testutil.DecodeGzipBase64(t, "H4sIAHYVzWEAA/OJimDgYeBiYWDgZ2BmYABjLgYI8fXWWdZ1B1UXqxmqFDAa+ERFAABCWw5/LQAAAA=="),
			originalName: "mystery.bin",
			wantFiles:    map[string]string{"0": "LZX"},
		},
		{
			id:           "q",
			data:         testutil.DecodeGzipBase64(t, "H4sIAEke2WEC/3MJZkhkZOBiZjRgYGdgYJBq0gi52HHtzoRWBoaTOwBe/THfHQAAAA=="),
			originalName: "mystery.bin",
			wantFiles:    map[string]string{"0": "QUANTUM"},
		},
		{
			id:           "ha",
			data:         testutil.DecodeGzipBase64(t, "H4sIABZ81WEC//NwZGRQYGJgYADhL8sWVYjEXktkMGBgYlTwcAQAJtAyQB0AAAA="),
			originalName: "mystery.bin",
			wantFiles:    map[string]string{"0": "HA"},
		},
		{
			id:           "applesingle",
			data:         testutil.DecodeGzipBase64(t, "H4sIACpmzGEAA2NgFWNgYGLABMxQbAfEjEDMAcT2QCwA5fsDMbeBZrz0es14hbkNQB4IOwYE+LgGe/q5+7gCAO9NUadaAAAA"),
			originalName: "mystery.bin",
			wantFiles:    map[string]string{"0": "APPLESINGLE"},
		},
		{
			id:           "macbinary",
			data:         testutil.DecodeGzipBase64(t, "H4sIALtlzGEAA2NgNGCgPmABEXc/8a+/+0nECsjMdfL0Q1fT2PhIl4HB19HZiQYOIBoAAMMU5G4AAQAA"),
			originalName: "mystery.bin",
			wantFiles:    map[string]string{"0": "MACB"},
		},
		{
			id:           "uue",
			data:         testutil.DecodeGzipBase64(t, "H4sIAIpgzGEAA0tKTc/MUzAzMVEw4FI2NTVV5UrgSs1L4QIA/50+/xgAAAA="),
			originalName: "mystery.bin",
			wantFiles:    map[string]string{"0": "UUE"},
		},
		{
			id:           "xxe",
			data:         testutil.DecodeGzipBase64(t, "H4sIAHhzzmEAA8tNLUlUKDZVKDEyMDI0NDI2NDQxMDWyUEg2NrcwM7NMMVBIq+BKSk3PzFMwMzFRMOAy9jYOM/aIdNTmSs1L4eICAEHmQxxAAAAA"),
			originalName: "mystery.bin",
			wantFiles:    map[string]string{"0": "XXENC"},
		},
		{
			id: "pak",
			data: testutil.BuildTestPAK([]struct {
				Name string
				Data []byte
			}{
				{Name: "hello.txt", Data: []byte("quake pak content")},
				{Name: "maps/e1m1.txt", Data: []byte("slipgate complex")},
			}),
			originalName: "mystery.bin",
			wantFiles: map[string]string{
				"hello.txt":     "quake pak content",
				"maps/e1m1.txt": "slipgate complex",
			},
		},
		{
			id: "far",
			data: testutil.BuildTestFAR(1, false, []struct {
				Name string
				Data []byte
			}{
				{Name: "readme.txt", Data: []byte("sims far 1a")},
				{Name: `data\item.dat`, Data: []byte("object data")},
			}),
			originalName: "mystery.bin",
			wantFiles: map[string]string{
				"readme.txt":    "sims far 1a",
				`data\item.dat`: "object data",
			},
		},
		{
			id:           "isz",
			data:         buildGoldenISZ(),
			originalName: "mystery.bin",
			wantFiles:    map[string]string{"0": "AIAIAIAIAIAIA"},
		},
		{
			id:           "spark",
			data:         buildGoldenSpark(),
			originalName: "mystery.bin",
			wantFiles:    map[string]string{"0": "SPARK"},
		},
		{
			id:           "arcfs",
			data:         buildGoldenArcFS(),
			originalName: "mystery.bin",
			wantFiles:    map[string]string{"0": "ARCFS"},
		},
		{
			id:           "binhex",
			data:         buildGoldenBinHex(),
			originalName: "mystery.bin",
			wantFiles:    map[string]string{"0": "BINHEX"},
		},
		{
			id:           "appledouble",
			data:         buildGoldenAppleDouble(),
			originalName: "mystery.bin",
			wantFiles:    map[string]string{"0.rsrc": "APPLEDOUBLE"},
		},
		{
			id:           "packit",
			data:         buildGoldenPackIt(),
			originalName: "mystery.bin",
			wantFiles:    map[string]string{"0": "PACKIT"},
		},
		{
			id:           "cpt",
			data:         buildGoldenCPT(),
			originalName: "mystery.bin",
			wantFiles:    map[string]string{"0": "COMPACTPRO"},
		},
		{
			id:           "stuffit",
			data:         buildGoldenStuffIt(),
			originalName: "mystery.bin",
			wantFiles:    map[string]string{"0": "STUFFIT"},
		},
		{
			id:           "nufx",
			data:         buildGoldenNuFX(),
			originalName: "mystery.bin",
			wantFiles:    map[string]string{"0": "NUFX"},
		},
		{
			id:           "binary2",
			data:         buildGoldenBinary2(),
			originalName: "mystery.bin",
			wantFiles:    map[string]string{"0": "BINARY2"},
		},
		{
			id:           "lynx",
			data:         buildGoldenLynx(),
			originalName: "mystery.bin",
			wantFiles:    map[string]string{"0": "LYNX"},
		},
		{
			id:           "c64arc",
			data:         buildGoldenC64ARC(),
			originalName: "mystery.bin",
			wantFiles:    map[string]string{"0": "C64ARC"},
		},
		{
			id:           "ace",
			data:         buildGoldenACE(),
			originalName: "mystery.bin",
			wantFiles:    map[string]string{"0": "ACE"},
		},
		{
			id:           "wad",
			data:         buildGoldenWAD(),
			originalName: "mystery.bin",
			wantFiles:    map[string]string{"LUMP0": "WAD"},
		},
		{
			id:           "grp",
			data:         buildGoldenGRP(),
			originalName: "mystery.bin",
			wantFiles:    map[string]string{"0.DAT": "GRP"},
		},
		{
			id:           "big",
			data:         buildGoldenBIG(),
			originalName: "mystery.bin",
			wantFiles:    map[string]string{"0": "BIG"},
		},
		{
			id:           "hrx",
			data:         []byte("<===> 0\nHRX"),
			originalName: "mystery.bin",
			wantFiles:    map[string]string{"0": "HRX"},
		},
		{
			id:           "xp3",
			data:         buildGoldenXP3(),
			originalName: "mystery.bin",
			wantFiles:    map[string]string{"0": "XP3"},
		},
		{
			id:           "rarc",
			data:         buildGoldenRARC(),
			originalName: "mystery.bin",
			wantFiles:    map[string]string{"0": "RARC"},
		},
		{
			id:           "mozmar",
			data:         buildGoldenMozMAR(),
			originalName: "mystery.bin",
			wantFiles:    map[string]string{"0": "MOZMAR"},
		},
		{
			id:           "dzip",
			data:         buildGoldenDzip(),
			originalName: "mystery.bin",
			wantFiles:    map[string]string{"0": "DZIP"},
		},
		{
			id:           "pack",
			data:         buildGoldenPack(),
			originalName: "mystery.bin",
			wantFiles:    map[string]string{"mystery.bin.out": "PACK"},
		},
		{
			id:           "mscompress",
			data:         buildGoldenMSCompress(),
			originalName: "mystery.bin",
			wantFiles:    map[string]string{"0.TXT": "MSCOMPRESS"},
		},
		{
			id:           "freeze",
			data:         buildGoldenFreezeV2(),
			originalName: "mystery.bin",
			wantFiles:    map[string]string{"mystery.bin.out": "FREEZE"},
		},
		{
			id:           "edipack",
			data:         buildGoldenEDIPack(),
			originalName: "mystery.bin",
			wantFiles:    map[string]string{"0": "EDIPACK"},
		},
		{
			id:           "qip",
			data:         buildGoldenQIP(),
			originalName: "mystery.bin",
			wantFiles:    map[string]string{"0": "AIAIAIAIAIAIA"},
		},
		{
			id:           "pcshrink",
			data:         buildGoldenPCShrink(),
			originalName: "mystery.bin",
			wantFiles:    map[string]string{"0": "AIAIAIAIAIAIA"},
		},
		{
			id:           "zpk2",
			data:         buildGoldenZPK2(),
			originalName: "mystery.bin",
			wantFiles:    map[string]string{"0": "AIAIAIAIAIAIA"},
		},
		{
			id:           "diet",
			data:         buildGoldenDIET(),
			originalName: "mystery.bin",
			wantFiles:    map[string]string{"mystery.bin.out": "DIET"},
		},
		{
			id:           "os2pack",
			data:         buildGoldenOS2Pack(),
			originalName: "mystery.bin",
			wantFiles:    map[string]string{"0": "ABAB"},
		},
		{
			id:           "bar",
			data:         buildGoldenSunBar(),
			originalName: "mystery.bin",
			wantFiles:    map[string]string{"0": "BAR"},
		},
		{
			id:           "aombar",
			data:         buildGoldenAomBar(),
			originalName: "mystery.bin",
			wantFiles:    map[string]string{"0": "AOMBAR"},
		},
		{
			id:           "lzip",
			data:         buildGoldenLzip(t),
			originalName: "hello.txt.lz",
			wantFiles:    map[string]string{"hello.txt": "Hello from GNU lzip 1.26!\nSecond line of text.\n"},
		},
		{
			id:           "xar",
			data:         buildGoldenXAR(),
			originalName: "mystery.bin",
			wantFiles:    map[string]string{"0": "XAR"},
		},
		{
			id:           "bga",
			data:         buildGoldenBGA(),
			originalName: "mystery.bin",
			wantFiles:    map[string]string{"0": "BGA"},
		},
		{
			id:           "nar",
			data:         buildGoldenNAR(),
			originalName: "mystery.bin",
			wantFiles:    map[string]string{"0": "NAR"},
		},
		{
			id:           "siva",
			data:         buildGoldenSiva(),
			originalName: "mystery.bin",
			wantFiles:    map[string]string{"0": "SIVA"},
		},
		{
			id:           "qfc",
			data:         buildGoldenQFC(),
			originalName: "mystery.bin",
			wantFiles:    map[string]string{"0": "QFC"},
		},
		{
			id:           "hmm",
			data:         buildGoldenHMM(),
			originalName: "mystery.bin",
			wantFiles:    map[string]string{"0": "HMM"},
		},
		{
			id:           "tpac",
			data:         buildGoldenTPAC(),
			originalName: "mystery.bin",
			wantFiles:    map[string]string{"0": "TPAC"},
		},
		{
			id:           "c64lbr",
			data:         buildGoldenC64LBR(),
			originalName: "mystery.bin",
			wantFiles:    map[string]string{"0": "C64LBR"},
		},
		{
			id:           "warc",
			data:         buildGoldenWARC(),
			originalName: "mystery.bin",
			wantFiles:    map[string]string{"0001_warcinfo.txt": "WARC"},
		},
		{
			id:           "cwf",
			data:         buildGoldenCWF(),
			originalName: "mystery.bin",
			wantFiles:    map[string]string{"0": "CWF"},
		},
		{
			id:           "pakleo",
			data:         buildGoldenPAKLEO(),
			originalName: "mystery.bin",
			wantFiles:    map[string]string{"0": "PAKLEO"},
		},
		{
			id:           "djarc",
			data:         buildGoldenDJArc(),
			originalName: "mystery.bin",
			wantFiles:    map[string]string{"0": "DJARC"},
		},
		{
			id:           "reduq",
			data:         buildGoldenReDuq(),
			originalName: "mystery.bin",
			wantFiles:    map[string]string{"0": "REDUQ"},
		},
		{
			id:           "akt",
			data:         buildGoldenAKT(),
			originalName: "mystery.bin",
			wantFiles:    map[string]string{"0": "AKT"},
		},
		{
			id:           "hit",
			data:         buildGoldenHIT(),
			originalName: "mystery.bin",
			wantFiles:    map[string]string{"0": "HIT"},
		},
		{
			id:           "semone",
			data:         buildGoldenSEMONE(),
			originalName: "mystery.bin",
			wantFiles:    map[string]string{"0": "SEMONE"},
		},
		{
			id:           "ybs",
			data:         buildGoldenYBS(),
			originalName: "mystery.bin",
			wantFiles:    map[string]string{"0": "YBS"},
		},
	}
}

func buildGoldenYBS() []byte {
	payload := []byte("YBS")
	// "YBS" + header bits 0x110001 (blockUnits=1, multiSubBlocks=1, bwtRev=1, e8e9=1)
	var out []byte
	out = append(out, 'Y', 'B', 'S', 0x01, 0x00, 0x11)
	// File table: "0\0" + origSize(3) + atime + mtime + terminator(0)
	out = append(out, '0', 0)
	var u32 [4]byte
	binary.LittleEndian.PutUint32(u32[:], uint32(len(payload)))
	out = append(out, u32[:]...)
	binary.LittleEndian.PutUint32(u32[:], 1700000000)
	out = append(out, u32[:]...)
	out = append(out, u32[:]...)
	out = append(out, 0)
	// Block header: full=1 (bit 0), dec==orig (bit 1), subLen=3 in bitlen(3)=2 bits (bits 2..3 = 0b11) => 0x0F
	out = append(out, 0x0F)
	// Sub-block header: stored=1 => 0x01
	out = append(out, 0x01)
	out = append(out, payload...)
	binary.LittleEndian.PutUint32(u32[:], crc32.ChecksumIEEE(payload))
	out = append(out, u32[:]...)
	return out
}

func buildGoldenSEMONE() []byte {
	payload := []byte("SEMONE")
	var hdr [43]byte
	copy(hdr[0:3], "SEM")
	binary.LittleEndian.PutUint16(hdr[3:5], 10602)
	crc := ^crc32.ChecksumIEEE(payload)
	binary.LittleEndian.PutUint32(hdr[6:10], crc)
	binary.LittleEndian.PutUint32(hdr[10:14], crc)
	binary.LittleEndian.PutUint16(hdr[14:16], 1) // store
	binary.LittleEndian.PutUint32(hdr[18:22], uint32(len(payload)))
	binary.LittleEndian.PutUint32(hdr[22:26], uint32(len(payload)))
	binary.LittleEndian.PutUint32(hdr[26:30], 0x58C5722A)
	hdr[30] = 0x20
	copy(hdr[31:43], "0           ")
	x := crc ^ crc ^ 1 ^ 0 ^ uint32(len(payload)) ^ uint32(len(payload)) ^ 0x58C5722A ^ 0x20
	for _, b := range hdr[31:43] {
		x ^= uint32(b)
	}
	hdr[5] = byte(x) ^ byte(x>>8) ^ byte(x>>16) ^ byte(x>>24)
	return append(hdr[:], payload...)
}

func buildGoldenHIT() []byte {
	payload := []byte("HIT")
	hdr := make([]byte, 26)
	binary.LittleEndian.PutUint16(hdr[0:2], 26)
	hdr[3] = 0x40 // CRC-32, Stored
	hdr[4] = 0
	binary.LittleEndian.PutUint32(hdr[5:9], uint32(len(payload)))
	binary.LittleEndian.PutUint32(hdr[9:13], uint32(len(payload)))
	binary.LittleEndian.PutUint16(hdr[13:15], 0x6BAA)
	binary.LittleEndian.PutUint16(hdr[15:17], 0x58CA)
	binary.LittleEndian.PutUint16(hdr[17:19], 0x0020)
	hdr[19] = 4
	binary.LittleEndian.PutUint32(hdr[20:24], crc32.ChecksumIEEE(payload))
	hdr[24] = 1
	hdr[25] = '0'
	sum := hdr[0] + hdr[1]
	for i := 3; i < len(hdr); i++ {
		sum += hdr[i]
	}
	hdr[2] = sum
	var b bytes.Buffer
	b.WriteString("UB")
	b.Write(hdr)
	b.Write(payload)
	return b.Bytes()
}

func buildGoldenAKT() []byte {
	payload := []byte("AKT")
	var b bytes.Buffer
	b.Write([]byte{'A', 'K', 'T', 9, 9, 0, 0, 0, 0})
	b.WriteByte(0) // pathLen
	var hdr [33]byte
	hdr[0] = '0'
	binary.LittleEndian.PutUint32(hdr[12:16], uint32(len(payload)))
	binary.LittleEndian.PutUint32(hdr[16:20], uint32(len(payload)))
	binary.LittleEndian.PutUint32(hdr[20:24], crc32.ChecksumIEEE(payload))
	binary.LittleEndian.PutUint16(hdr[24:26], 0xB54A)
	binary.LittleEndian.PutUint16(hdr[26:28], 0x58FA)
	hdr[28] = 0x20
	hdr[29] = 0 // raw
	b.Write(hdr[:])
	b.Write(payload)
	return b.Bytes()
}

func buildGoldenReDuq() []byte {
	// Single-symbol or minimal 2-symbol? Let's encode "REDUQ" with freqs: R=1,E=1,D=1,U=1,Q=1.
	// Tree build order (1-indexed):
	// 1:'D'(1), 2:'E'(1), 3:'Q'(1), 4:'R'(1), 5:'U'(1)
	// merge(1,2)->6(2), merge(3,4)->7(2), merge(5,6)->8(3), merge(7,8)->9(5)
	// bit 1=left, bit 0=right:
	// 'R' (4): 9->7(1)->4(0) => bits [1, 0]
	// 'E' (2): 9->8(0)->6(0)->2(0) => bits [0, 0, 0]
	// 'D' (1): 9->8(0)->6(0)->1(1) => bits [0, 0, 1]
	// 'U' (5): 9->8(0)->5(1) => bits [0, 1]
	// 'Q' (3): 9->7(1)->3(1) => bits [1, 1]
	// Bitstream LSB-first: 1,0, 0,0,0, 0,0,1 | 0,1, 1,1
	// byte 0 = b10000001 = 0x81, byte 1 = b00001110 = 0x0E
	var b bytes.Buffer
	b.WriteString("rdqx")
	_ = binary.Write(&b, binary.LittleEndian, uint32(0x3F8CCCCD)) // 1.1f
	name := bytes.Repeat([]byte{' '}, 12)
	name[0] = '0'
	b.Write(name)
	_ = binary.Write(&b, binary.LittleEndian, uint64(0x4014000000000000)) // 5.0
	var freqs [256]byte
	for _, ch := range []byte("REDUQ") {
		freqs[ch] = 1
	}
	b.Write(freqs[:])
	b.Write([]byte{0x81, 0x0E})
	return b.Bytes()
}

func buildGoldenCWF() []byte {
	var b bytes.Buffer
	b.WriteString("FSJr")
	_ = binary.Write(&b, binary.LittleEndian, uint16(0)) // commentLen
	_ = binary.Write(&b, binary.LittleEndian, uint32(0)) // nxtHdr
	_ = binary.Write(&b, binary.LittleEndian, uint16(0x5AD3))
	_ = binary.Write(&b, binary.LittleEndian, uint16(0x58CF))
	_ = binary.Write(&b, binary.LittleEndian, uint32(3))
	b.WriteString("0\x00")
	b.WriteByte(0) // stored
	b.WriteString("CWF")
	return b.Bytes()
}

func buildGoldenPAKLEO() []byte {
	payload := []byte("PAKLEO")
	crc := ^crc32.Update(^uint32(0), crc32.IEEETable, payload)
	var b bytes.Buffer
	b.WriteString("LEOLZW - (c) Leonardus Leonardi 1993\x1a")
	b.Write([]byte{0x25, 0x00})
	b.WriteString("-ll0-")
	_ = binary.Write(&b, binary.LittleEndian, uint32(len(payload)))
	_ = binary.Write(&b, binary.LittleEndian, uint32(len(payload)))
	_ = binary.Write(&b, binary.LittleEndian, uint16(0x6F3A))
	_ = binary.Write(&b, binary.LittleEndian, uint16(0x596E))
	_ = binary.Write(&b, binary.LittleEndian, uint16(0x0020))
	_ = binary.Write(&b, binary.LittleEndian, crc)
	b.WriteByte(1)
	b.WriteByte('0')
	b.Write(payload)
	return b.Bytes()
}

func buildGoldenDJArc() []byte {
	payload := []byte("DJARC")
	var comp bytes.Buffer
	var chdr [32]byte
	copy(chdr[0:8], "DJcomp\x00\x00")
	chdr[8] = '0'
	binary.LittleEndian.PutUint16(chdr[22:24], 0) // store
	binary.LittleEndian.PutUint32(chdr[24:28], uint32(len(payload)))
	comp.Write(chdr[:])
	comp.Write(payload)

	var b bytes.Buffer
	b.WriteString("DJarc \x00\x00")
	_ = binary.Write(&b, binary.LittleEndian, uint16(1))
	var ent [21]byte
	binary.LittleEndian.PutUint32(ent[0:4], 10+21)
	binary.LittleEndian.PutUint32(ent[4:8], uint32(comp.Len()))
	ent[8] = '0'
	b.Write(ent[:])
	b.Write(comp.Bytes())
	return b.Bytes()
}

func buildGoldenSunBar() []byte {
	setSum := func(blk []byte) {
		for i := 48; i < 56; i++ {
			blk[i] = ' '
		}
		var sum int
		for _, b := range blk {
			sum += int(b)
		}
		copy(blk[48:56], fmt.Sprintf("%06o\x00 ", sum))
	}
	var out bytes.Buffer
	var vhdr [512]byte
	copy(vhdr[0:8], "0000000\x00")
	copy(vhdr[24:36], "00000000000\x00")
	vhdr[65] = 'V'
	copy(vhdr[67:71], "1\x00\x00\x00")
	vhdr[71] = '0'
	setSum(vhdr[:])
	out.Write(vhdr[:])

	var fhdr [512]byte
	copy(fhdr[0:8], " 100644\x00")
	copy(fhdr[24:36], fmt.Sprintf("%011o\x00", 3))
	fhdr[64] = '0'
	copy(fhdr[84:], "0\x00")
	setSum(fhdr[:])
	out.Write(fhdr[:])
	var dataBlk [512]byte
	copy(dataBlk[:], "BAR")
	out.Write(dataBlk[:])
	out.Write(make([]byte, 512))
	return out.Bytes()
}

func buildGoldenAomBar() []byte {
	enc16 := func(s string) []byte {
		u := utf16.Encode([]rune(s))
		b := make([]byte, len(u)*2)
		for i, c := range u {
			binary.LittleEndian.PutUint16(b[i*2:i*2+2], c)
		}
		return b
	}
	payload := []byte("AOMBAR")
	var out bytes.Buffer
	out.Write(make([]byte, 296))
	dataOff := int64(out.Len())
	out.Write(payload)
	tableOff := int64(out.Len())
	root := enc16(`data\`)
	_ = binary.Write(&out, binary.LittleEndian, uint32(len(root)/2))
	out.Write(root)
	_ = binary.Write(&out, binary.LittleEndian, uint32(1))
	p := enc16("0")
	_ = binary.Write(&out, binary.LittleEndian, dataOff)
	_ = binary.Write(&out, binary.LittleEndian, int32(len(payload)))
	_ = binary.Write(&out, binary.LittleEndian, int32(len(payload)))
	_ = binary.Write(&out, binary.LittleEndian, int32(len(payload)))
	_ = binary.Write(&out, binary.LittleEndian, int32(len(p)/2))
	out.Write(p)
	_ = binary.Write(&out, binary.LittleEndian, uint32(0))
	raw := out.Bytes()
	copy(raw[0:4], "ESPN")
	binary.LittleEndian.PutUint32(raw[4:8], 6)
	binary.LittleEndian.PutUint32(raw[8:12], 0x44332211)
	binary.LittleEndian.PutUint32(raw[280:284], 1)
	binary.LittleEndian.PutUint64(raw[288:296], uint64(tableOff))
	return raw
}

func buildGoldenLzip(t *testing.T) []byte {
	t.Helper()
	b, err := base64.StdEncoding.DecodeString("TFpJUAEMACQZSZhvEBWITIn8mZl1NRlpn17XoLJxIeWkQ5VkbSS/OFW0SfT4iFp3q4noh7FejyzNsY3/+5zQAGG9WoQvAAAAAAAAAFQAAAAAAAAA")
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func buildGoldenXAR() []byte {
	payload := []byte("XAR")
	tocXML := `<xar><toc><file id="1"><name>0</name><type>file</type><data><length>3</length><offset>0</offset><size>3</size><encoding style="application/octet-stream"/></data></file></toc></xar>`
	var zbuf bytes.Buffer
	zw := zlib.NewWriter(&zbuf)
	_, _ = zw.Write([]byte(tocXML))
	_ = zw.Close()
	var out bytes.Buffer
	out.WriteString("xar!")
	_ = binary.Write(&out, binary.BigEndian, uint16(28))
	_ = binary.Write(&out, binary.BigEndian, uint16(1))
	_ = binary.Write(&out, binary.BigEndian, uint64(zbuf.Len()))
	_ = binary.Write(&out, binary.BigEndian, uint64(len(tocXML)))
	_ = binary.Write(&out, binary.BigEndian, uint32(0))
	out.Write(zbuf.Bytes())
	out.Write(payload)
	return out.Bytes()
}

func buildGoldenBGA() []byte {
	payload := []byte("BGA")
	var gz bytes.Buffer
	gw := gzip.NewWriter(&gz)
	_, _ = gw.Write(payload)
	_ = gw.Close()
	var body bytes.Buffer
	body.WriteString("GZIP")
	_ = binary.Write(&body, binary.LittleEndian, uint32(gz.Len()))
	_ = binary.Write(&body, binary.LittleEndian, uint32(len(payload)))
	_ = binary.Write(&body, binary.LittleEndian, uint16(0x5821))
	_ = binary.Write(&body, binary.LittleEndian, uint16(0))
	body.WriteByte(0x20)
	body.WriteByte(0)
	_ = binary.Write(&body, binary.LittleEndian, uint16(0))
	_ = binary.Write(&body, binary.LittleEndian, uint16(0))
	_ = binary.Write(&body, binary.LittleEndian, uint16(1))
	body.WriteByte('0')
	var sum uint32
	for _, b := range body.Bytes() {
		sum += uint32(b)
	}
	var out bytes.Buffer
	_ = binary.Write(&out, binary.LittleEndian, sum)
	out.Write(body.Bytes())
	out.Write(gz.Bytes())
	return out.Bytes()
}

func buildGoldenNAR() []byte {
	var b bytes.Buffer
	put := func(s string) {
		_ = binary.Write(&b, binary.LittleEndian, uint64(len(s)))
		b.WriteString(s)
		if rem := len(s) % 8; rem != 0 {
			b.Write(make([]byte, 8-rem))
		}
	}
	for _, tok := range []string{"nix-archive-1", "(", "type", "directory", "entry", "(", "name", "0", "node", "(", "type", "regular", "contents", "NAR", ")", ")", ")"} {
		put(tok)
	}
	return b.Bytes()
}

func buildGoldenSiva() []byte {
	payload := []byte("SIVA")
	var idx bytes.Buffer
	idx.WriteString("IBA\x01")
	_ = binary.Write(&idx, binary.BigEndian, uint32(1))
	idx.WriteByte('0')
	_ = binary.Write(&idx, binary.BigEndian, uint32(0o644))
	_ = binary.Write(&idx, binary.BigEndian, int64(0))
	_ = binary.Write(&idx, binary.BigEndian, uint64(0))
	_ = binary.Write(&idx, binary.BigEndian, uint64(len(payload)))
	_ = binary.Write(&idx, binary.BigEndian, crc32.ChecksumIEEE(payload))
	_ = binary.Write(&idx, binary.BigEndian, uint32(0))
	idxSize := uint64(idx.Len() + 24)
	blkSize := uint64(len(payload)) + idxSize
	var out bytes.Buffer
	out.Write(payload)
	out.Write(idx.Bytes())
	_ = binary.Write(&out, binary.BigEndian, uint32(1))
	_ = binary.Write(&out, binary.BigEndian, idxSize)
	_ = binary.Write(&out, binary.BigEndian, blkSize)
	_ = binary.Write(&out, binary.BigEndian, crc32.ChecksumIEEE(idx.Bytes()))
	return out.Bytes()
}

func buildGoldenQFC() []byte {
	payload := []byte("QFC")
	var out bytes.Buffer
	out.WriteString("QF\x1a")
	out.WriteByte(0x1a)
	_ = binary.Write(&out, binary.LittleEndian, crc32.ChecksumIEEE(payload))
	_ = binary.Write(&out, binary.LittleEndian, uint32(0x58210000))
	out.WriteByte(0x20) // 1-byte size
	out.WriteByte(byte(len(payload)))
	out.WriteByte(1)
	out.WriteByte('0')
	out.Write(payload)
	return out.Bytes()
}

func buildGoldenHMM() []byte {
	payload := []byte("HMM")
	var dir bytes.Buffer
	dir.WriteByte(1)
	dir.WriteByte(0)
	dir.WriteByte('0')
	_ = binary.Write(&dir, binary.LittleEndian, uint32(40+11))
	_ = binary.Write(&dir, binary.LittleEndian, uint32(len(payload)))
	var out bytes.Buffer
	out.WriteString("HMMSYS PackFile\n")
	_ = binary.Write(&out, binary.LittleEndian, uint32(0x1a))
	out.Write(make([]byte, 12))
	_ = binary.Write(&out, binary.LittleEndian, uint32(1))
	_ = binary.Write(&out, binary.LittleEndian, uint32(dir.Len()))
	out.Write(dir.Bytes())
	out.Write(payload)
	return out.Bytes()
}

func buildGoldenTPAC() []byte {
	var out bytes.Buffer
	out.Write([]byte{4, 'T', 'P', 'A', 'C', 3, '1', '.', '7'})
	out.WriteByte(1)
	var name [12]byte
	name[0] = '0'
	out.Write(name[:])
	_ = binary.Write(&out, binary.LittleEndian, int32(4))
	out.WriteString("TPAC")
	return out.Bytes()
}

func buildGoldenC64LBR() []byte {
	return []byte("DWB 1 \r0\rP\r 6 \rC64LBR")
}

func buildGoldenWARC() []byte {
	return []byte("WARC/1.0\r\nWARC-Type: warcinfo\r\nContent-Type: application/warc-fields\r\nContent-Length: 4\r\n\r\nWARC\r\n\r\n")
}

func buildGoldenISZ() []byte {
	const dataStart = 255
	dclPayload := []byte{0x00, 0x04, 0x82, 0x24, 0x25, 0x8f, 0x80, 0x7f} // "AIAIAIAIAIAIA"
	dirPos := uint32(dataStart + len(dclPayload))
	var dirBuf bytes.Buffer
	_ = binary.Write(&dirBuf, binary.LittleEndian, uint16(1))
	_ = binary.Write(&dirBuf, binary.LittleEndian, uint16(6))
	_ = binary.Write(&dirBuf, binary.LittleEndian, uint16(0))

	filePos := dirPos + uint32(dirBuf.Len())
	var fileBuf bytes.Buffer
	fileBuf.WriteByte(0)
	_ = binary.Write(&fileBuf, binary.LittleEndian, uint16(0))
	_ = binary.Write(&fileBuf, binary.LittleEndian, uint32(13))
	_ = binary.Write(&fileBuf, binary.LittleEndian, uint32(len(dclPayload)))
	_ = binary.Write(&fileBuf, binary.LittleEndian, uint32(dataStart))
	_ = binary.Write(&fileBuf, binary.LittleEndian, uint16(0x2154))
	_ = binary.Write(&fileBuf, binary.LittleEndian, uint16(0x6000))
	_ = binary.Write(&fileBuf, binary.LittleEndian, uint32(0))
	_ = binary.Write(&fileBuf, binary.LittleEndian, uint16(31))
	fileBuf.Write([]byte{0, 0, 0, 0, 1, '0'})

	hdr := make([]byte, dataStart)
	binary.LittleEndian.PutUint32(hdr[0:4], 0x8C655D13)
	copy(hdr[4:8], []byte{0x3A, 0x01, 0x02, 0x00})
	binary.LittleEndian.PutUint16(hdr[12:14], 1)
	binary.LittleEndian.PutUint32(hdr[41:45], dirPos)
	binary.LittleEndian.PutUint16(hdr[49:51], 1)
	binary.LittleEndian.PutUint32(hdr[51:55], filePos)

	var out bytes.Buffer
	out.Write(hdr)
	out.Write(dclPayload)
	out.Write(dirBuf.Bytes())
	out.Write(fileBuf.Bytes())
	return out.Bytes()
}

func buildGoldenSpark() []byte {
	payload := []byte("SPARK")
	var hdr [41]byte
	hdr[0] = 0x1A
	hdr[1] = 0x82
	hdr[2] = '0'
	binary.LittleEndian.PutUint32(hdr[15:19], uint32(len(payload)))
	binary.LittleEndian.PutUint16(hdr[19:21], 0x2154)
	binary.LittleEndian.PutUint16(hdr[21:23], 0x6000)
	binary.LittleEndian.PutUint16(hdr[23:25], crc16.ChecksumARC(payload))
	binary.LittleEndian.PutUint32(hdr[25:29], uint32(len(payload)))
	binary.LittleEndian.PutUint32(hdr[29:33], 0xFFFFFF48)
	binary.LittleEndian.PutUint32(hdr[33:37], 0x12345678)
	binary.LittleEndian.PutUint32(hdr[37:41], 0x00000003)
	var out bytes.Buffer
	out.Write(hdr[:])
	out.Write(payload)
	out.Write([]byte{0x1A, 0x80})
	return out.Bytes()
}

func buildGoldenArcFS() []byte {
	payload := []byte("ARCFS")
	var rec [36]byte
	rec[0] = 0x82
	rec[1] = '0'
	binary.LittleEndian.PutUint32(rec[12:16], uint32(len(payload)))
	binary.LittleEndian.PutUint32(rec[16:20], 0xFFFFFF48)
	binary.LittleEndian.PutUint32(rec[20:24], 0x12345678)
	binary.LittleEndian.PutUint32(rec[24:28], (uint32(crc16.ChecksumARC(payload))<<16)|0x03)
	binary.LittleEndian.PutUint32(rec[28:32], uint32(len(payload)))
	binary.LittleEndian.PutUint32(rec[32:36], 0)

	var hdr [96]byte
	copy(hdr[:8], "Archive\x00")
	binary.LittleEndian.PutUint32(hdr[8:12], 36)
	binary.LittleEndian.PutUint32(hdr[12:16], 96+36)
	binary.LittleEndian.PutUint32(hdr[16:20], 100)
	binary.LittleEndian.PutUint32(hdr[20:24], 100)

	var out bytes.Buffer
	out.Write(hdr[:])
	out.Write(rec[:])
	out.Write(payload)
	return out.Bytes()
}

func buildGoldenBinHex() []byte {
	const alpha = "!\"#$%&'()*+,-012345689@ABCDEFGHIJKLMNPQRSTUVXYZ[`abcdefhijklmpqr"
	dataFork := []byte("BINHEX")
	var raw bytes.Buffer
	raw.WriteByte(1)
	raw.WriteByte('0')
	raw.WriteByte(0)
	raw.WriteString("TEXTttxt")
	_ = binary.Write(&raw, binary.BigEndian, uint16(0))
	_ = binary.Write(&raw, binary.BigEndian, uint32(len(dataFork)))
	_ = binary.Write(&raw, binary.BigEndian, uint32(0))
	_ = binary.Write(&raw, binary.BigEndian, crc16.ChecksumXMODEM(raw.Bytes()))
	raw.Write(dataFork)
	_ = binary.Write(&raw, binary.BigEndian, crc16.ChecksumXMODEM(dataFork))
	_ = binary.Write(&raw, binary.BigEndian, uint16(0))

	var out bytes.Buffer
	out.WriteString("(This file must be converted with BinHex 4.0)\r\n\r\n:")
	var bitBuf uint32
	bits := 0
	for _, b := range raw.Bytes() {
		bitBuf = (bitBuf << 8) | uint32(b)
		bits += 8
		for bits >= 6 {
			bits -= 6
			out.WriteByte(alpha[(bitBuf>>uint(bits))&0x3F])
		}
	}
	if bits > 0 {
		out.WriteByte(alpha[(bitBuf<<uint(6-bits))&0x3F])
	}
	out.WriteString(":\r\n")
	return out.Bytes()
}

func buildGoldenAppleDouble() []byte {
	name := []byte("0")
	rsrc := []byte("APPLEDOUBLE")
	var out bytes.Buffer
	_ = binary.Write(&out, binary.BigEndian, uint32(0x00051607))
	_ = binary.Write(&out, binary.BigEndian, uint32(0x00020000))
	out.Write(make([]byte, 16))
	_ = binary.Write(&out, binary.BigEndian, uint16(2))
	off1 := uint32(26 + 24)
	off2 := off1 + uint32(len(name))
	_ = binary.Write(&out, binary.BigEndian, uint32(3))
	_ = binary.Write(&out, binary.BigEndian, off1)
	_ = binary.Write(&out, binary.BigEndian, uint32(len(name)))
	_ = binary.Write(&out, binary.BigEndian, uint32(2))
	_ = binary.Write(&out, binary.BigEndian, off2)
	_ = binary.Write(&out, binary.BigEndian, uint32(len(rsrc)))
	out.Write(name)
	out.Write(rsrc)
	return out.Bytes()
}

func buildGoldenPackIt() []byte {
	payload := []byte("PACKIT")
	var hdr [94]byte
	hdr[0] = 1
	hdr[1] = '0'
	copy(hdr[64:72], "TEXTttxt")
	binary.BigEndian.PutUint32(hdr[76:80], uint32(len(payload)))
	binary.BigEndian.PutUint16(hdr[92:94], crc16.ChecksumXMODEM(hdr[:92]))
	var out bytes.Buffer
	out.WriteString("PMag")
	out.Write(hdr[:])
	out.Write(payload)
	_ = binary.Write(&out, binary.BigEndian, crc16.ChecksumXMODEM(payload))
	out.WriteString("PEnd")
	return out.Bytes()
}

func buildGoldenCPT() []byte {
	payload := []byte("COMPACTPRO")
	var body bytes.Buffer
	body.Write(make([]byte, 8))
	body.Write(payload)
	dirOff := uint32(body.Len())

	var dir bytes.Buffer
	_ = binary.Write(&dir, binary.BigEndian, uint16(1))
	dir.WriteByte(0)
	dir.WriteByte(1)
	dir.WriteByte('0')
	var meta [45]byte
	meta[0] = 1
	binary.BigEndian.PutUint32(meta[1:5], 8)
	copy(meta[5:13], "TEXTttxt")
	binary.BigEndian.PutUint32(meta[23:27], ^crc32.ChecksumIEEE(payload))
	binary.BigEndian.PutUint32(meta[33:37], uint32(len(payload)))
	binary.BigEndian.PutUint32(meta[41:45], uint32(len(payload)))
	dir.Write(meta[:])

	dirBytes := dir.Bytes()
	_ = binary.Write(&body, binary.BigEndian, ^crc32.ChecksumIEEE(dirBytes))
	body.Write(dirBytes)
	raw := body.Bytes()
	raw[0] = 1
	raw[1] = 1
	binary.BigEndian.PutUint32(raw[4:8], dirOff)
	return raw
}

func buildGoldenStuffIt() []byte {
	payload := []byte("STUFFIT")
	var mhdr [112]byte
	mhdr[2] = 1
	mhdr[3] = '0'
	copy(mhdr[66:74], "TEXTttxt")
	binary.BigEndian.PutUint32(mhdr[88:92], uint32(len(payload)))
	binary.BigEndian.PutUint32(mhdr[96:100], uint32(len(payload)))
	binary.BigEndian.PutUint16(mhdr[102:104], crc16.ChecksumARC(payload))
	binary.BigEndian.PutUint16(mhdr[110:112], crc16.ChecksumARC(mhdr[:110]))

	var arcHdr [22]byte
	copy(arcHdr[0:4], "SIT!")
	binary.BigEndian.PutUint16(arcHdr[4:6], 1)
	binary.BigEndian.PutUint32(arcHdr[6:10], uint32(22+112+len(payload)))
	copy(arcHdr[10:14], "rLau")
	arcHdr[14] = 1

	var out bytes.Buffer
	out.Write(arcHdr[:])
	out.Write(mhdr[:])
	out.Write(payload)
	return out.Bytes()
}

func buildGoldenNuFX() []byte {
	payload := []byte("NUFX")
	const attrib = 58
	recHdr := make([]byte, attrib+2*16)
	copy(recHdr[0:4], []byte{0x4E, 0xF5, 0x46, 0xD8})
	binary.LittleEndian.PutUint16(recHdr[6:8], attrib)
	binary.LittleEndian.PutUint16(recHdr[8:10], 3)
	binary.LittleEndian.PutUint32(recHdr[10:14], 2)
	binary.LittleEndian.PutUint16(recHdr[14:16], 1)
	binary.LittleEndian.PutUint16(recHdr[16:18], '/')
	// Thread 0: filename "0"
	binary.LittleEndian.PutUint16(recHdr[attrib:attrib+2], 3)
	binary.LittleEndian.PutUint32(recHdr[attrib+8:attrib+12], 1)
	binary.LittleEndian.PutUint32(recHdr[attrib+12:attrib+16], 1)
	// Thread 1: data fork "NUFX"
	t1 := attrib + 16
	binary.LittleEndian.PutUint16(recHdr[t1:t1+2], 2)
	binary.LittleEndian.PutUint16(recHdr[t1+6:t1+8], crc16.UpdateXMODEM(0xFFFF, payload))
	binary.LittleEndian.PutUint32(recHdr[t1+8:t1+12], uint32(len(payload)))
	binary.LittleEndian.PutUint32(recHdr[t1+12:t1+16], uint32(len(payload)))
	binary.LittleEndian.PutUint16(recHdr[4:6], crc16.ChecksumXMODEM(recHdr[6:]))

	totalLen := 48 + len(recHdr) + 1 + len(payload)
	var mhdr [48]byte
	copy(mhdr[0:6], []byte{0x4E, 0xF5, 0x46, 0xE9, 0x6C, 0xE5})
	binary.LittleEndian.PutUint32(mhdr[8:12], 1)
	binary.LittleEndian.PutUint16(mhdr[28:30], 2)
	binary.LittleEndian.PutUint32(mhdr[38:42], uint32(totalLen))
	binary.LittleEndian.PutUint16(mhdr[6:8], crc16.ChecksumXMODEM(mhdr[8:48]))

	var out bytes.Buffer
	out.Write(mhdr[:])
	out.Write(recHdr)
	out.WriteByte('0')
	out.Write(payload)
	return out.Bytes()
}

func buildGoldenBinary2() []byte {
	payload := []byte("BINARY2")
	var hdr [128]byte
	hdr[0], hdr[1], hdr[2] = 0x0A, 0x47, 0x4C
	hdr[4] = 0x04
	hdr[18] = 0x02
	hdr[20] = byte(len(payload))
	hdr[23] = 1
	hdr[24] = '0'
	hdr[126] = 1
	var out bytes.Buffer
	out.Write(hdr[:])
	out.Write(payload)
	out.Write(make([]byte, 128-len(payload)))
	return out.Bytes()
}

func buildGoldenLynx() []byte {
	payload := []byte("LYNX")
	var dir bytes.Buffer
	dir.Write([]byte{0x01, 0x08, 0x0B, 0x08, 0x0A, 0x00, 0x99, '"', 'L', '"', 0, 0, 0, 0x0D})
	dir.WriteString(" 1  *LYNX BY GOEXTRACT*\r 1 \r")
	dir.WriteByte('0')
	for i := 1; i < 16; i++ {
		dir.WriteByte(0xA0)
	}
	dir.WriteString("\r 1\rP\r 5 \r")
	for dir.Len() < 254 {
		dir.WriteByte(0)
	}
	var out bytes.Buffer
	out.Write(dir.Bytes())
	out.Write(payload)
	out.Write(make([]byte, 254-len(payload)))
	return out.Bytes()
}

func buildGoldenC64ARC() []byte {
	payload := []byte("C64ARC")
	var sum uint16
	var crc2 byte
	for _, b := range payload {
		crc2++
		sum += uint16(b ^ crc2)
	}
	var out bytes.Buffer
	out.WriteByte(2) // version 2
	out.WriteByte(0) // Store
	_ = binary.Write(&out, binary.LittleEndian, sum)
	out.WriteByte(byte(len(payload)))
	out.WriteByte(0)
	out.WriteByte(0)
	_ = binary.Write(&out, binary.LittleEndian, uint16(1))
	out.WriteByte('P')
	out.WriteByte(1)
	out.WriteByte('0')
	out.WriteByte(0)
	_ = binary.Write(&out, binary.LittleEndian, uint16(0x1491))
	out.Write(payload)
	for out.Len() < 254 {
		out.WriteByte(0)
	}
	return out.Bytes()
}

func buildGoldenACE() []byte {
	wrap := func(body []byte) []byte {
		var b bytes.Buffer
		_ = binary.Write(&b, binary.LittleEndian, uint16(^crc32.ChecksumIEEE(body)))
		_ = binary.Write(&b, binary.LittleEndian, uint16(len(body)))
		b.Write(body)
		return b.Bytes()
	}
	var mainBody bytes.Buffer
	mainBody.WriteByte(0)
	_ = binary.Write(&mainBody, binary.LittleEndian, uint16(1<<8)) // V20FORMAT
	mainBody.WriteString("**ACE**")
	mainBody.Write([]byte{20, 20, 2, 0})
	_ = binary.Write(&mainBody, binary.LittleEndian, uint32(0x28416000))
	mainBody.Write(make([]byte, 8))
	mainBody.WriteByte(0)

	payload := []byte("ACE")
	var fBody bytes.Buffer
	fBody.WriteByte(1)
	_ = binary.Write(&fBody, binary.LittleEndian, uint16(1)) // ADDSIZE
	_ = binary.Write(&fBody, binary.LittleEndian, uint32(len(payload)))
	_ = binary.Write(&fBody, binary.LittleEndian, uint32(len(payload)))
	_ = binary.Write(&fBody, binary.LittleEndian, uint32(0x28416000))
	_ = binary.Write(&fBody, binary.LittleEndian, uint32(0x20))
	_ = binary.Write(&fBody, binary.LittleEndian, ^crc32.ChecksumIEEE(payload))
	fBody.Write([]byte{0, 0}) // Store
	_ = binary.Write(&fBody, binary.LittleEndian, uint16(5))
	_ = binary.Write(&fBody, binary.LittleEndian, uint16(0))
	_ = binary.Write(&fBody, binary.LittleEndian, uint16(1))
	fBody.WriteByte('0')

	var out bytes.Buffer
	out.Write(wrap(mainBody.Bytes()))
	out.Write(wrap(fBody.Bytes()))
	out.Write(payload)
	return out.Bytes()
}

func buildGoldenWAD() []byte {
	payload := []byte("WAD")
	var b bytes.Buffer
	b.WriteString("IWAD")
	_ = binary.Write(&b, binary.LittleEndian, uint32(1))
	_ = binary.Write(&b, binary.LittleEndian, uint32(12+len(payload)))
	b.Write(payload)
	_ = binary.Write(&b, binary.LittleEndian, uint32(12))
	_ = binary.Write(&b, binary.LittleEndian, uint32(len(payload)))
	var name [8]byte
	copy(name[:], "LUMP0")
	b.Write(name[:])
	return b.Bytes()
}

func buildGoldenGRP() []byte {
	payload := []byte("GRP")
	var b bytes.Buffer
	b.WriteString("KenSilverman")
	_ = binary.Write(&b, binary.LittleEndian, uint32(1))
	var name [12]byte
	copy(name[:], "0.DAT")
	b.Write(name[:])
	_ = binary.Write(&b, binary.LittleEndian, uint32(len(payload)))
	b.Write(payload)
	return b.Bytes()
}

func buildGoldenBIG() []byte {
	payload := []byte("BIG")
	dataStart := uint32(16 + 8 + 2)
	total := dataStart + uint32(len(payload))
	var b bytes.Buffer
	b.WriteString("BIGF")
	_ = binary.Write(&b, binary.LittleEndian, total)
	_ = binary.Write(&b, binary.BigEndian, uint32(1))
	_ = binary.Write(&b, binary.BigEndian, dataStart)
	_ = binary.Write(&b, binary.BigEndian, dataStart)
	_ = binary.Write(&b, binary.BigEndian, uint32(len(payload)))
	b.WriteString("0\x00")
	b.Write(payload)
	return b.Bytes()
}

func buildGoldenXP3() []byte {
	payload := []byte("XP3")
	wrap := func(tag string, body []byte) []byte {
		var b bytes.Buffer
		b.WriteString(tag)
		_ = binary.Write(&b, binary.LittleEndian, uint64(len(body)))
		b.Write(body)
		return b.Bytes()
	}
	var arc bytes.Buffer
	arc.Write([]byte{0x58, 0x50, 0x33, 0x0D, 0x0A, 0x20, 0x0A, 0x1A, 0x8B, 0x67, 0x01})
	arc.Write(make([]byte, 8))
	off := uint64(arc.Len())
	arc.Write(payload)
	idxOff := uint64(arc.Len())

	var info bytes.Buffer
	_ = binary.Write(&info, binary.LittleEndian, uint32(0))
	_ = binary.Write(&info, binary.LittleEndian, uint64(len(payload)))
	_ = binary.Write(&info, binary.LittleEndian, uint64(len(payload)))
	u16 := utf16.Encode([]rune("0"))
	_ = binary.Write(&info, binary.LittleEndian, uint16(len(u16)))
	for _, c := range u16 {
		_ = binary.Write(&info, binary.LittleEndian, c)
	}
	var segm bytes.Buffer
	_ = binary.Write(&segm, binary.LittleEndian, uint32(0))
	_ = binary.Write(&segm, binary.LittleEndian, off)
	_ = binary.Write(&segm, binary.LittleEndian, uint64(len(payload)))
	_ = binary.Write(&segm, binary.LittleEndian, uint64(len(payload)))
	var adlr [4]byte
	binary.LittleEndian.PutUint32(adlr[:], adler32.Checksum(payload))

	var sub bytes.Buffer
	sub.Write(wrap("info", info.Bytes()))
	sub.Write(wrap("segm", segm.Bytes()))
	sub.Write(wrap("adlr", adlr[:]))
	idx := wrap("File", sub.Bytes())
	arc.WriteByte(0) // uncompressed index
	_ = binary.Write(&arc, binary.LittleEndian, uint64(len(idx)))
	arc.Write(idx)
	raw := arc.Bytes()
	binary.LittleEndian.PutUint64(raw[11:19], idxOff)
	return raw
}

func buildGoldenRARC() []byte {
	strBytes := []byte("root\x000\x00")
	fileData := []byte("RARC")
	var nodes bytes.Buffer
	nodes.WriteString("ROOT")
	_ = binary.Write(&nodes, binary.BigEndian, uint32(0))
	_ = binary.Write(&nodes, binary.BigEndian, uint16(0))
	_ = binary.Write(&nodes, binary.BigEndian, uint16(1))
	_ = binary.Write(&nodes, binary.BigEndian, uint32(0))

	var files bytes.Buffer
	_ = binary.Write(&files, binary.BigEndian, uint16(0))
	_ = binary.Write(&files, binary.BigEndian, uint16(0))
	files.Write([]byte{0x11, 0})
	_ = binary.Write(&files, binary.BigEndian, uint16(5)) // "0"
	_ = binary.Write(&files, binary.BigEndian, uint32(0))
	_ = binary.Write(&files, binary.BigEndian, uint32(len(fileData)))
	_ = binary.Write(&files, binary.BigEndian, uint32(0))

	nodesOffRel := uint32(0x20)
	filesOffRel := nodesOffRel + uint32(nodes.Len())
	strOffRel := filesOffRel + uint32(files.Len())
	dataOffRel := strOffRel + uint32(len(strBytes))
	totalSize := 0x20 + dataOffRel + uint32(len(fileData))

	var hdr [64]byte
	copy(hdr[0:4], "RARC")
	binary.BigEndian.PutUint32(hdr[4:8], totalSize)
	binary.BigEndian.PutUint32(hdr[8:12], 0x20)
	binary.BigEndian.PutUint32(hdr[12:16], dataOffRel)
	binary.BigEndian.PutUint32(hdr[16:20], uint32(len(fileData)))
	binary.BigEndian.PutUint32(hdr[32:36], 1)
	binary.BigEndian.PutUint32(hdr[36:40], nodesOffRel)
	binary.BigEndian.PutUint32(hdr[40:44], 1)
	binary.BigEndian.PutUint32(hdr[44:48], filesOffRel)
	binary.BigEndian.PutUint32(hdr[48:52], uint32(len(strBytes)))
	binary.BigEndian.PutUint32(hdr[52:56], strOffRel)

	var arc bytes.Buffer
	arc.Write(hdr[:])
	arc.Write(nodes.Bytes())
	arc.Write(files.Bytes())
	arc.Write(strBytes)
	arc.Write(fileData)
	return arc.Bytes()
}

func buildGoldenMozMAR() []byte {
	payload := []byte("MOZMAR")
	var arc bytes.Buffer
	arc.WriteString("MAR1")
	arc.Write(make([]byte, 16)) // indexOff(4) + size(8) + numSigs(4)
	off := uint32(arc.Len())
	arc.Write(payload)
	idxOff := uint32(arc.Len())
	var idx bytes.Buffer
	_ = binary.Write(&idx, binary.BigEndian, off)
	_ = binary.Write(&idx, binary.BigEndian, uint32(len(payload)))
	_ = binary.Write(&idx, binary.BigEndian, uint32(0o644))
	idx.WriteString("0\x00")
	_ = binary.Write(&arc, binary.BigEndian, uint32(idx.Len()))
	arc.Write(idx.Bytes())
	raw := arc.Bytes()
	binary.BigEndian.PutUint32(raw[4:8], idxOff)
	binary.BigEndian.PutUint64(raw[8:16], uint64(len(raw)))
	return raw
}

func buildGoldenDzip() []byte {
	payload := []byte("DZIP")
	var zb bytes.Buffer
	zw := zlib.NewWriter(&zb)
	_, _ = zw.Write(payload)
	_ = zw.Close()
	comp := zb.Bytes()

	var b bytes.Buffer
	b.Write([]byte{'D', 'Z', 3, 2})
	dirOff := uint32(12 + len(comp))
	_ = binary.Write(&b, binary.LittleEndian, dirOff)
	_ = binary.Write(&b, binary.LittleEndian, uint32(1))
	b.Write(comp)
	var rec [32]byte
	binary.LittleEndian.PutUint32(rec[0:4], 12)
	binary.LittleEndian.PutUint32(rec[4:8], uint32(len(comp)))
	binary.LittleEndian.PutUint32(rec[8:12], uint32(len(payload)))
	binary.LittleEndian.PutUint16(rec[12:14], 2) // "0\0"
	binary.LittleEndian.PutUint32(rec[16:20], archiveutil.CRC32Uninverted(payload))
	binary.LittleEndian.PutUint32(rec[20:24], 0) // TYPE_NORMAL
	binary.LittleEndian.PutUint32(rec[28:32], uint32(len(payload)))
	b.Write(rec[:])
	b.WriteString("0\x00")
	return b.Bytes()
}

func buildGoldenPack() []byte {
	// "PACK" -> 4 unique bytes P, A, C, K + EOF:
	// depth=4, leaves=[1, 1, 1, 2 (stored 0)]
	// codes: K=0000, EOF=0001, C=001, A=01, P=1
	// "PACK"+EOF = 1 01 001 0000 0001 -> 10100100 00000100 = 0xA4, 0x04
	return []byte{
		0x1f, 0x1e, 0, 0, 0, 4,
		4, 1, 1, 1, 0,
		'P', 'A', 'C', 'K',
		0xa4, 0x04,
	}
}

func buildGoldenMSCompress() []byte {
	payload := []byte("MSCOMPRESS")
	var ext bytes.Buffer
	_ = binary.Write(&ext, binary.LittleEndian, uint32(len(payload)))
	ext.WriteString("0\x00TXT\x00")
	var b bytes.Buffer
	b.Write([]byte{0x4b, 0x57, 0x41, 0x4a, 0x88, 0xf0, 0x27, 0xd1}) // KWAJ
	_ = binary.Write(&b, binary.LittleEndian, uint16(0))            // Store
	_ = binary.Write(&b, binary.LittleEndian, uint16(14+ext.Len()))
	_ = binary.Write(&b, binary.LittleEndian, uint16(0x0019)) // origLen + name + ext
	b.Write(ext.Bytes())
	b.Write(payload)
	return b.Bytes()
}

func buildGoldenFreezeV2() []byte {
	// Minimal Freeze v2 adaptive Huffman encoder for "FREEZE" + EOF (256).
	const nChar = 511
	const t = nChar*2 - 1
	const root = t - 1
	freq := make([]uint32, t+1)
	son := make([]int, t)
	prnt := make([]int, t+nChar)
	for i := 0; i < nChar; i++ {
		freq[i] = 1
		son[i] = i + t
		prnt[i+t] = i
	}
	for i, j := 0, nChar; j <= root; i, j = i+2, j+1 {
		freq[j] = freq[i] + freq[i+1]
		son[j] = i
		prnt[i] = j
		prnt[i+1] = j
	}
	freq[t] = 0xffff
	prnt[root] = 0

	var out []byte
	var bitbuf uint32
	bitlen := 0
	putLow := func(v uint32, n int) {
		mask := (uint32(1) << uint(n)) - 1
		bitbuf |= (v & mask) << uint(32-n-bitlen)
		bitlen += n
		for bitlen >= 8 {
			out = append(out, byte(bitbuf>>24))
			bitbuf <<= 8
			bitlen -= 8
		}
	}
	update := func(c int) {
		c = prnt[c+t]
		for {
			freq[c]++
			k := freq[c]
			l := c + 1
			if k > freq[l] {
				for k > freq[l+1] {
					l++
				}
				freq[c] = freq[l]
				freq[l] = k
				i := son[c]
				prnt[i] = l
				if i < t {
					prnt[i+1] = l
				}
				j := son[l]
				son[l] = i
				prnt[j] = c
				if j < t {
					prnt[j+1] = c
				}
				son[c] = j
				c = l
			}
			c = prnt[c]
			if c == 0 {
				break
			}
		}
	}
	encode := func(c int) {
		k := prnt[c+t]
		var hc uint32
		ln := 0
		for {
			hc |= uint32(k&1) << uint(ln)
			ln++
			k = prnt[k]
			if k == root {
				break
			}
		}
		putLow(hc, ln)
		update(c)
	}
	for _, ch := range []byte("FREEZE") {
		encode(int(ch))
	}
	encode(256)
	if bitlen > 0 {
		out = append(out, byte(bitbuf>>24))
	}
	// Default Freeze v2 table: 0,0,1,2,6,19,34,0 -> header bytes:
	hdrVal := (((((6 << 4) | 2) << 3) | 1) << 3)
	res := []byte{0x1f, 0x9f, byte(hdrVal & 0xff), byte(hdrVal >> 8), 19}
	return append(res, out...)
}

func buildGoldenEDIPack() []byte {
	payload := []byte("EDIPACK")
	var b bytes.Buffer
	b.WriteString("EDILZSS2")
	var name [13]byte
	name[0] = '0'
	b.Write(name[:])
	_ = binary.Write(&b, binary.LittleEndian, uint32(len(payload)))
	b.WriteByte(0xff)
	b.Write(payload)
	return b.Bytes()
}

func buildGoldenQIP() []byte {
	dclSample := []byte{0x00, 0x04, 0x82, 0x24, 0x25, 0x8f, 0x80, 0x7f}
	want := []byte("AIAIAIAIAIAIA")
	var b bytes.Buffer
	b.WriteString("QP")
	_ = binary.Write(&b, binary.LittleEndian, uint16(1))
	_ = binary.Write(&b, binary.LittleEndian, uint32(16))
	b.WriteByte(0x02)
	b.Write(make([]byte, 7))
	_ = binary.Write(&b, binary.LittleEndian, uint32(32))
	b.Write(make([]byte, 12))
	b.WriteString("QD\x00\x00")
	_ = binary.Write(&b, binary.LittleEndian, uint32(len(dclSample)))
	_ = binary.Write(&b, binary.LittleEndian, uint16(1))
	_ = binary.Write(&b, binary.LittleEndian, crc32.ChecksumIEEE(want))
	b.Write([]byte{0x20, 0x00, 0x60, 0x21, 0x28})
	_ = binary.Write(&b, binary.LittleEndian, uint32(len(want)))
	var name [13]byte
	name[0] = '0'
	b.Write(name[:])
	b.Write(dclSample)
	return b.Bytes()
}

func buildGoldenPCShrink() []byte {
	dclSample := []byte{0x00, 0x04, 0x82, 0x24, 0x25, 0x8f, 0x80, 0x7f}
	var hdr [58]byte
	binary.LittleEndian.PutUint16(hdr[14:16], 0x74)
	binary.LittleEndian.PutUint16(hdr[16:18], 1)
	binary.LittleEndian.PutUint16(hdr[18:20], 0x74)
	var mhdr [168]byte
	mhdr[0] = '0'
	binary.LittleEndian.PutUint32(mhdr[136:140], uint32(len(dclSample)))
	var b bytes.Buffer
	b.Write(hdr[:])
	b.Write(mhdr[:])
	b.Write(dclSample)
	return b.Bytes()
}

func buildGoldenZPK2() []byte {
	dclSample := []byte{0x00, 0x04, 0x82, 0x24, 0x25, 0x8f, 0x80, 0x7f}
	var b bytes.Buffer
	b.WriteString("zpk2")
	_ = binary.Write(&b, binary.LittleEndian, uint16(1))
	var rec [33]byte
	rec[0] = '0'
	binary.LittleEndian.PutUint32(rec[13:17], 39)
	binary.LittleEndian.PutUint32(rec[17:21], uint32(len(dclSample)))
	binary.LittleEndian.PutUint32(rec[29:33], 13)
	b.Write(rec[:])
	b.Write(dclSample)
	return b.Bytes()
}

func buildGoldenDIET() []byte {
	// 4 literals ('D','I','E','T') + stop code (00 [FF] 00):
	// flag bits: 1,1,1,1, 0,0, 0,0 => 0x000F
	comp := []byte{0x0f, 0x00, 'D', 'I', 'E', 'T', 0xff}
	var b bytes.Buffer
	b.Write([]byte{0xb4, 0x4c, 0xcd, 0x21, 0x9d, 0x89, 'd', 'l', 'z'})
	b.WriteByte(0)
	_ = binary.Write(&b, binary.LittleEndian, uint16(len(comp)))
	_ = binary.Write(&b, binary.LittleEndian, crc16.ChecksumARC(comp))
	b.WriteByte(0)
	_ = binary.Write(&b, binary.LittleEndian, uint16(4))
	b.Write(comp)
	return b.Bytes()
}

func buildGoldenOS2Pack() []byte {
	// IBM LZW 12-bit codes for "ABAB": 66('A'+1), 67('B'+1), 257("AB"), 0(EOF)
	comp := []byte{0x04, 0x20, 0x43, 0x10, 0x10, 0x00}
	var b bytes.Buffer
	b.Write([]byte{0xa5, 0x96, 0xfe, 0xff})
	b.Write([]byte{0x21, 0x28, 0x00, 0x60, 0x20, 0, 0, 0})
	_ = binary.Write(&b, binary.LittleEndian, uint32(0)) // eaPos
	_ = binary.Write(&b, binary.LittleEndian, uint32(4)) // origLen
	_ = binary.Write(&b, binary.LittleEndian, uint32(0)) // nextPos
	_ = binary.Write(&b, binary.LittleEndian, uint16(1)) // fnLen
	b.WriteByte('0')
	b.Write(comp)
	return b.Bytes()
}

func TestAllRegisteredFormatsPresent(t *testing.T) {
	want := []string{
		"abe", "acb", "ace", "afx", "ain", "akt", "aldus", "allegro", "alz", "amg", "amipack", "aombar", "appledouble", "applesingle", "ar", "ar7", "arcfs", "arg", "arh",
		"arhangel", "arq", "arx", "asd", "atomik", "bar", "bga", "big", "binary2", "binhex", "binscii", "blakhole", "blink", "blorb", "bsa", "btoa", "bzip2", "c64arc", "c64lbr", "car", "caz",
		"cfl3", "cmz", "compact", "compress", "cork", "cpio", "cpmhuf", "cpt", "cpz", "crlzh", "crm", "cru", "crunch", "cwf", "diet", "djarc", "dms", "dwc", "dzip", "edipack", "egg", "eri",
		"esp", "far", "fiz", "foxsqz", "freeze", "grp", "gsarc", "gzip", "ha", "hap", "hit", "hmm", "hpack", "hrx", "hyp", "imp", "imploder", "isz", "jar",
		"jrc", "kgb", "lbr", "lhark", "lhwarp", "lif", "lim", "lob", "lynx", "lza", "lzip", "lzs", "lzs221", "lzw",
		"lzx", "lzz", "macbinary", "mar", "mdcd", "mediapaq", "micrognosis", "mozmar", "mpc", "msa", "mscompress", "mszp", "mw", "nar", "npack",
		"nsk", "nufx", "oberon", "os2pack", "pack", "packdev", "packdir", "packfire", "packice", "packit", "pak", "pakleo", "paq", "pc64", "pcshrink", "pft", "pma", "powerpacker", "put", "q", "qfc", "qip", "qrst", "qwk", "rarc", "rax",
		"red", "reduq", "rkv", "rnc", "rnca", "sar", "selectware", "semone", "shrink", "siva", "sky", "spark", "squash", "squeeze", "sqx", "sqz", "stc", "stuffit", "sunpkg", "swag", "tar", "tc", "tnef", "tpac", "tsc", "ttcomp", "uc",
		"uha", "uue", "wad", "warc", "wraptor", "wrp", "x", "xar", "xie", "xp3", "xpk", "xx34", "xxe", "xz", "yac", "ybs", "yenc", "yz1", "zar", "zet",
		"zip", "zoo", "zpk", "zpk2",
	}
	all := format.All()
	if len(all) != len(want) {
		t.Fatalf("registered format count = %d, want %d", len(all), len(want))
	}
	for i, id := range want {
		if all[i].ID() != id {
			t.Errorf("format[%d] = %q, want %q", i, all[i].ID(), id)
		}
	}
}

func TestSqueezeV2Variant(t *testing.T) {
	sq2Data := testutil.DecodeGzipBase64(t, "H4sIAHRH0GEAA/v134DBwFAfiAyNjBgYpK4xKIbkTWdmYGRgYlj3f83/s////7skBQC2Nc1TJgAAAA==")
	r := bytes.NewReader(sq2Data)
	size := int64(len(sq2Data))

	// Must identify as squeeze without extension and have zero cross-format collisions.
	for _, other := range format.All() {
		pr := other.Probe(r, size)
		if other.ID() == "squeeze" {
			if pr.Confidence != format.ConfidenceExact || pr.Variant != "SQ2" {
				t.Fatalf("squeeze Probe(SQ2) = %+v, want Exact variant SQ2", pr)
			}
		} else if pr.Confidence != format.ConfidenceNone {
			t.Errorf("COLLISION: format %q falsely matched SQ2 fixture (probe=%+v)", other.ID(), pr)
		}
	}

	m, err := identify.Identify(r, size, "mystery.bin", "")
	if err != nil || m.Kind != identify.KindNative || m.ID != "squeeze" {
		t.Fatalf("Identify(SQ2) = (%+v, %v), want native squeeze", m, err)
	}
	sink := testutil.NewMemorySink()
	if err := m.Format.Extract(r, size, sink, format.ExtractOptions{}); err != nil {
		t.Fatalf("Extract(SQ2) error: %v", err)
	}
	if string(sink.Files["0"]) != "SQ2" {
		t.Fatalf("Extract(SQ2) file '0' = %q, want %q", string(sink.Files["0"]), "SQ2")
	}
}

func TestConformanceAndCrossFormatProbeMatrix(t *testing.T) {
	fixtures := buildGoldenFixtures(t)
	allFormats := format.All()

	for _, fx := range fixtures {
		t.Run(fx.id, func(t *testing.T) {
			f, ok := format.ByID(fx.id)
			if !ok {
				t.Fatalf("format %q not registered", fx.id)
			}

			r := bytes.NewReader(fx.data)
			size := int64(len(fx.data))

			// 1. Cross-format Probe collision matrix (filename-independent).
			for _, other := range allFormats {
				pr := other.Probe(r, size)
				if other.ID() == fx.id {
					if fx.headerless {
						if pr.Confidence != format.ConfidenceNone {
							t.Errorf("headerless format %q unexpectedly matched Probe: %+v", fx.id, pr)
						}
					} else if pr.Confidence < format.ConfidenceExact {
						t.Errorf("format %q Probe() = %+v, want >= ConfidenceExact", fx.id, pr)
					}
				} else if pr.Confidence != format.ConfidenceNone {
					t.Errorf("COLLISION: format %q falsely matched fixture %q (probe=%+v)", other.ID(), fx.id, pr)
				}
			}

			// 2. Identification pipeline check (without filename extension for non-headerless formats).
			match, err := identify.Identify(r, size, fx.originalName, "")
			if err != nil {
				t.Fatalf("Identify(%q) error: %v", fx.id, err)
			}
			if match.Kind != identify.KindNative || match.ID != fx.id {
				t.Fatalf("Identify(%q) = %+v, want native id=%q", fx.id, match, fx.id)
			}

			// 3. List entries.
			opts := format.ExtractOptions{OriginalName: fx.originalName}
			entries, err := f.List(r, size, opts)
			if err != nil {
				t.Fatalf("List(%q) error: %v", fx.id, err)
			}
			if len(entries) != len(fx.wantFiles) {
				t.Fatalf("List(%q) returned %d entries, want %d", fx.id, len(entries), len(fx.wantFiles))
			}

			// 4. Extract entries and verify exact contents.
			sink := testutil.NewMemorySink()
			if err := f.Extract(r, size, sink, opts); err != nil {
				t.Fatalf("Extract(%q) error: %v", fx.id, err)
			}
			if len(sink.Files) != len(fx.wantFiles) {
				t.Fatalf("Extract(%q) produced %d files, want %d", fx.id, len(sink.Files), len(fx.wantFiles))
			}
			for name, wantContent := range fx.wantFiles {
				got, exists := sink.Files[name]
				if !exists {
					t.Errorf("Extract(%q) missing file %q (got keys: %v)", fx.id, name, sink.Files)
					continue
				}
				if string(got) != wantContent {
					t.Errorf("Extract(%q) file %q = %q, want %q", fx.id, name, string(got), wantContent)
				}
			}

			// 5. Robustness: Probe and Extract must never panic on empty or truncated prefixes.
			for trunc := 0; trunc < len(fx.data); trunc++ {
				tr := bytes.NewReader(fx.data[:trunc])
				_ = f.Probe(tr, int64(trunc))
				_ = f.Extract(tr, int64(trunc), testutil.NewMemorySink(), opts)
			}
		})
	}
}

func TestFARVariants1Band3(t *testing.T) {
	f, _ := format.ByID("far")

	for _, tc := range []struct {
		name    string
		version int32
		use1B   bool
		wantVar string
	}{
		{"v1A", 1, false, "1A"},
		{"v1B", 1, true, "1B"},
		{"v3", 3, false, "3"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			data := testutil.BuildTestFAR(tc.version, tc.use1B, []struct {
				Name string
				Data []byte
			}{
				{Name: "alpha.txt", Data: []byte("hello far")},
				{Name: "beta.bin", Data: []byte{1, 2, 3, 4}},
			})
			r := bytes.NewReader(data)
			pr := f.Probe(r, int64(len(data)))
			if pr.Confidence != format.ConfidenceExact || pr.Variant != tc.wantVar {
				t.Fatalf("Probe = %+v, want Exact variant %q", pr, tc.wantVar)
			}
			sink := testutil.NewMemorySink()
			if err := f.Extract(r, int64(len(data)), sink, format.ExtractOptions{}); err != nil {
				t.Fatalf("Extract failed: %v", err)
			}
			if string(sink.Files["alpha.txt"]) != "hello far" || !bytes.Equal(sink.Files["beta.bin"], []byte{1, 2, 3, 4}) {
				t.Fatalf("unexpected extracted files: %+v", sink.Files)
			}
		})
	}
}

func TestSFXOverlayDetectionAndExtraction(t *testing.T) {
	// Wrap a real ASD01 archive behind a valid 512-byte DOS MZ EXE stub.
	asdData := testutil.DecodeGzipBase64(t, "H4sIAIjf0mEC/3MMdjEwlGJkYDRgZmBg+L3VLq9oi3LIkkYRBsdgFwDdA9LHHQAAAA==")
	stub := testutil.BuildDOSMZStub()
	sfx := append(stub, asdData...)

	r := bytes.NewReader(sfx)
	match, err := identify.Identify(r, int64(len(sfx)), "selfextract.exe", "")
	if err != nil {
		t.Fatalf("Identify SFX error: %v", err)
	}
	if match.Kind != identify.KindNative || match.ID != "asd" || match.DataOffset != 512 || match.Source != "probe+sfx" {
		t.Fatalf("unexpected SFX match: %+v", match)
	}

	sink := testutil.NewMemorySink()
	sr := bytes.NewReader(sfx[match.DataOffset:])
	if err := match.Format.Extract(sr, int64(len(asdData)), sink, format.ExtractOptions{}); err != nil {
		t.Fatalf("Extract SFX error: %v", err)
	}
	if string(sink.Files["0"]) != "ASD" {
		t.Fatalf("extracted SFX content = %q, want %q", string(sink.Files["0"]), "ASD")
	}
}

func TestSystemPackageAndLegacyFallbackIdentification(t *testing.T) {
	systemCases := []struct {
		name string
		data []byte
		id   string
	}{
		{"7z", []byte{'7', 'z', 0xbc, 0xaf, 0x27, 0x1c, 0x00, 0x04}, "7z"},
		{"rar", []byte{'R', 'a', 'r', '!', 0x1a, 0x07, 0x01, 0x00}, "rar"},
		{"zstd", []byte{0x28, 0xb5, 0x2f, 0xfd, 0x00, 0x00, 0x00, 0x00}, "zstd"},
		{"lz4", []byte{0x04, 0x22, 0x4d, 0x18, 0x64, 0x40, 0xa7, 0x00}, "lz4"},
		{"cab", []byte("MSCF\x00\x00\x00\x00\x20\x00\x00\x00"), "cab"},
		{"rpm", []byte{0xed, 0xab, 0xee, 0xdb, 0x03, 0x00, 0x00, 0x00}, "rpm"},
	}

	for _, tc := range systemCases {
		t.Run("system_"+tc.name, func(t *testing.T) {
			m, err := identify.Identify(bytes.NewReader(tc.data), int64(len(tc.data)), "no_extension", "")
			if err != nil {
				t.Fatalf("Identify error: %v", err)
			}
			if m.Kind != identify.KindSystemPackage || m.ID != tc.id {
				t.Fatalf("got %+v, want KindSystemPackage id=%q", m, tc.id)
			}
		})
	}

	// Unsupported legacy format detected via idarc (extensionless).
	bix := []byte("BIX0\x00\x00\x00\x00testpayload")
	m, err := identify.Identify(bytes.NewReader(bix), int64(len(bix)), "mystery_blob", "")
	if err != nil {
		t.Fatalf("Identify BIX error: %v", err)
	}
	if m.Kind != identify.KindUnsupportedLegacy || m.Source != "idarc" {
		t.Fatalf("got %+v, want KindUnsupportedLegacy via idarc", m)
	}
}

// TestRealWorldLocalSamples verifies goExtract against the multi-file ASD01/ASD02
// and MAr (Store/LZH/BWT/PPM) samples in sibling sourcekris repos when present.
func TestRealWorldLocalSamples(t *testing.T) {
	parent := filepath.Clean(filepath.Join("..", "..", ".."))

	asdDir := filepath.Join(parent, "goasd", "samples")
	if entries, err := os.ReadDir(asdDir); err == nil {
		for _, de := range entries {
			if filepath.Ext(de.Name()) != ".asd" {
				continue
			}
			p := filepath.Join(asdDir, de.Name())
			t.Run("goasd_"+de.Name(), func(t *testing.T) {
				f, err := os.Open(p)
				if err != nil {
					t.Fatal(err)
				}
				defer f.Close()
				info, _ := f.Stat()

				m, err := identify.Identify(f, info.Size(), "stripped_name", "")
				if err != nil || m.Kind != identify.KindNative || m.ID != "asd" {
					t.Fatalf("Identify(%s) = (%+v, %v), want native asd", p, m, err)
				}
				sink := testutil.NewMemorySink()
				if err := m.Format.Extract(f, info.Size(), sink, format.ExtractOptions{TestOnly: true}); err != nil {
					t.Fatalf("Extract(%s) failed: %v", p, err)
				}
				if len(sink.Order) == 0 {
					t.Fatalf("Extract(%s) produced 0 files", p)
				}
			})
		}
	}

	marDir := filepath.Join(parent, "goMAr", "samples")
	if entries, err := os.ReadDir(marDir); err == nil {
		for _, de := range entries {
			if filepath.Ext(de.Name()) != ".MAR" && filepath.Ext(de.Name()) != ".mar" {
				continue
			}
			p := filepath.Join(marDir, de.Name())
			t.Run("goMAr_"+de.Name(), func(t *testing.T) {
				f, err := os.Open(p)
				if err != nil {
					t.Fatal(err)
				}
				defer f.Close()
				info, _ := f.Stat()

				m, err := identify.Identify(f, info.Size(), "stripped_name", "")
				if err != nil || m.Kind != identify.KindNative || m.ID != "mar" {
					t.Fatalf("Identify(%s) = (%+v, %v), want native mar", p, m, err)
				}
				sink := testutil.NewMemorySink()
				if err := m.Format.Extract(f, info.Size(), sink, format.ExtractOptions{TestOnly: true}); err != nil {
					t.Fatalf("Extract(%s) failed: %v", p, err)
				}
				if len(sink.Order) == 0 {
					t.Fatalf("Extract(%s) produced 0 files", p)
				}
			})
		}
	}
}
