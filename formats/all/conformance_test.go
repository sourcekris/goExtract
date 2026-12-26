package all_test

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"

	_ "github.com/sourcekris/goExtract/formats/all"
	"github.com/sourcekris/goExtract/internal/identify"
	"github.com/sourcekris/goExtract/internal/testutil"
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
	}
}

func TestAllRegisteredFormatsPresent(t *testing.T) {
	want := []string{
		"acb", "ain", "alz", "amg", "applesingle", "ar7", "arg", "arh",
		"arhangel", "arq", "arx", "asd", "blink", "bsa", "car", "caz",
		"cmz", "cpz", "crlzh", "cru", "crunch", "dwc", "egg", "eri",
		"esp", "far", "gsarc", "ha", "hap", "hyp", "imp", "jar",
		"jrc", "kgb", "lbr", "lhark", "lim", "lza", "lzs", "lzw",
		"lzx", "lzz", "macbinary", "mar", "mdcd", "micrognosis", "mpc", "mw",
		"nsk", "pak", "paq", "pft", "pma", "put", "q", "rax",
		"rkv", "sar", "sky", "squeeze", "sqx", "sqz", "tsc", "uc",
		"uha", "uue", "x", "xie", "xxe", "yac", "zar", "zet",
		"zoo", "zpk",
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
		{"zip", []byte("PK\x03\x04\x14\x00\x00\x00\x08\x00"), "zip"},
		{"gzip", []byte{0x1f, 0x8b, 0x08, 0x00, 0x00, 0x00, 0x00, 0x00}, "gzip"},
		{"bzip2", []byte("BZh91AY&SY"), "bzip2"},
		{"xz", []byte{0xfd, '7', 'z', 'X', 'Z', 0x00, 0x00, 0x01}, "xz"},
		{"7z", []byte{'7', 'z', 0xbc, 0xaf, 0x27, 0x1c, 0x00, 0x04}, "7z"},
		{"rar", []byte{'R', 'a', 'r', '!', 0x1a, 0x07, 0x01, 0x00}, "rar"},
		{"zstd", []byte{0x28, 0xb5, 0x2f, 0xfd, 0x00, 0x00, 0x00, 0x00}, "zstd"},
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
