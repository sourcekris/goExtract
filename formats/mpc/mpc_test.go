package mpc

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"testing"

	"github.com/sourcekris/goExtract/internal/testutil"
	"github.com/sourcekris/goExtract/pkg/format"
)

const (
	mpcGoldenB64 = "H4sIAAAAAAAEAPMNMJZiAIIjq9VCUquU7ZiBbBBmZDDwDXCWZmKSAgAt0jR7IgAAAA=="
	mpcAllB64    = "H4sIAAAAAAAEAF2WZzQcDLPHlehdRCdED9FZqy+iW6InrFiLtVh9dUH0iLJiJVoSEb2XbLB6l2jRe4kSvZdo8T557/3w3Dtn5pyZM/P/Ml/+PwMjKVY8PHw88J0MSLCeZAATHh5e7z9FggcCgURNLU1BBOTs2pUf2yJI7z607q3M6Yih5dHVJzX4l26WxpavkQQPj0vmr05NR+uvTn+kToiQIBrELK9qBFIXB2dLwybCaHl+DXAAuPob2wjVDLJlPdbD/GEFr9lpfZhf2t7VNOSktV/IEmJW76ZklXGda0XzaBAS4ZMwSjPzLLdH0/CAS/0lVroT76snigRI8oHSRKHfPiPuFoDfK4eT8/obRT/BUHPrfnaiy9VM5AS94kXQ5+mWisEGI58cOw5mK4US87l4dD/97PwWiyIHbFkX+1Zg+3EY98kWW6IkDvKIbigtAlONvGQsnitClZVnlaLcn1eEdVCvW694b3zRn1dOEMa4jeNKT71Or2QqLXNIkFPgV0GeiIUkE8Khh3OSh1MZaLbGKsVDp/kEw6vExozAtcl3CUPKsbm4jbnXBufRpazu28uVUvcFKHligsLwM3iQgB6jKwPJY2tcqdy0LA85d9SwHbgKryPTUJ5QSP1A/mZipaSQhC5oCIjflesuT3mo5w7adb40VDtYjS9vPQLXiqqcMq9+r6QBxR/gfn/kSVa8KlY3bNshjW+r4XD3PuzB7ykRqzum73RrybErRPZxLgft9dGLNVZ0MyQ1GgMfNa14dZI7sHvpUrlbo3FS6lm03Vy5irSPecp4i5uA+MF02oIGlDW9D4Gv21pUMndSNCjgIqnfqDxT29py/TVMNMhhDMbfKJGmaHEWxcZUnftskJpRxa65N+os/c9OTGWAXW801QXGB/MZHeZPwGpxqQzgJxgRlJ7BLjuDvu0iJUqQpVpEdlSe6IZ+xAHEN8rF0v86bVC1Kbh2wLBn9S4xy+oOo5EAh8OoiRJN3tiQD0v2uIXDfCfWmoUh+62Ffcm9c4g1WWabMWneTRrEDEmFnW7XVpqaRZmUyRg71kRBiS2vDGom7cu63lpTw4fRK7AiqkmI+fL4Xj5E4Q9gzcz9nm8hy8cES4gp4kZm1dwzK3w2a/OU2RaD8JWD+cScMa35wt2YV1hWHVgdC5iwcovoi7JLe48Pjr9/eiHEmTWyt2/kljAknK+IYwf45R0raxhZtFhl9wJnKqqasW67ToLA/UihvYC5D7f85gdxAc2THmlkHZsOFffK6/Y7uJlY9/LPy+d+9czaPPMuAYpZL2VQfQp3/iEg0Og5+iY/fHv8NL/x5IthTE50tQTGHx4E8s1CRjj7Z57XxKcBXcs8S/H3p0ng7L8nJcq5D34x3UKQn4sMrwMXR5Xlt7xcWqeDahOin7lSe6dknU3ktShtsqoBlPdKFGg4z1lNK0KPZ/DJW1GHue93LgENt23uQWvVbXv6Zq3nCMNg9mrQIXNvw4aSUYhcdfgxqWXbThRNxExV+KnchjLFC48A7h1OspxfbSc5yeKygovkVSTKTJdU0emZy+fDBY1s1I8FdmFQqiD/+vtHSS/5XLnpVOC0bJS0cWqr3POv6rKJWIXj1LMe3IV6RJDZSLzqG/10UFcHEhwxepU2+5NK06mbI1oiAdYYTj7r3wwIFE2U/MxztE6sNTfPFROYyra4t6F1SXT0AqvOFeNL3yk1IxGqg2u727KhrUwviZCrfND+EKitbUdJYjP3me3RZp/X8sfXqewOAgVwXdn86sTP9nwxHuI9FnueGHxpB06kkPZ1H72WHB6vGB2Z6mOC0eQOXogEN2k/D/9oGFPwspH/iLbZpeRb9m/h/EEketasJgpAUj6Ae8CAOz0/SSGDA+B7n75Hg3H2qr69wtBTPf8z4/dcir9Ed3X6CQe9BYG0/CqYzaFgAoZ0wqh1shCnZHY5qRxqa8F7V1I6sRnD0aavw0HF9eBg3TdiwctOim8RRsn53lnnvJtaMpfg1DOpDMpxJyWIrtE7R2m/BwYIkAU5YfiIaQ6zwydNusvRWGIzf9YQpydiDRqfzwQKxDCFRjLk4xm694okaH8d+jiPFr33KXmitLVZPWNc+cyslPr7lv4A+Vh+4j09M2QJ8+KWCZZ1vAyRgP9k99tY/bpZUbDZp+c1mPFXomaVIfoueT8DJ9uOiviffVl8eqg7ZSGBrYgrc33KJzzZr2xO7LLmClPCvc/YOa58yvsowtnY4ofdWQpmvsSFjmJ2iMAXW1SGRJyjns6kVdcSbSPdQnEzLBoTobnjSM+WV1bSD5mAElzpHtl61hsNIuZUwUhUH/38KLFvXUutmwu6ZP7Ay4+4mq/CfUDvTZHBOXpnAA1t0Zv/zY/IPIkSk7XYxp53e7UMN2WGNl0YNuO5te6IIFLUSmwOCN7h0B1uJByu4Ixh28ZpyH7Eo6wFSpO6Vp0GZMQ2Dko49LX+skz8uU+MbVJ3qv8j8834dIWfDBF1gRILm/EsO1D6Ema9hceHoaH9ymSwHz2AvYNIdOnSzVpdiXZZW5yLoj2t8EGfBUfJnarX5u3Oyd9TQ0pJ23amRmbCevSwVS9h2o7japPEzGBvzGTpKk9JQJ4srWfSPruJAPaifq4J/0WUvi2R3+HQbF4flVPjL2CFT0IstoKdB2LXRJz+LeqFT9buzsa7hY+Dtjs+miyIVSP4zKiJ20mRVIaO7i1zajnxoRCszJbdlXGUzEboEaJsW69EflKCir8igsoZTJA5Hph2XBylO2DMNtvFMr5emRsy91zdqnAjSxbrjkSyaLENZNnIGnsvuTjcZ5vNlD2t74G4utgEzfVRnzf0ZESYZl7Nd+P/j7nj/dfc8W71TfD+N8jwHhsYmT4VVdMB/9v/raXw3f78s5Yn+Hui/Vhf3/AvAZgOp+LTFYAzJFxUY9HH64lstI4LS/g5+WA2OW/VxioTTWpSeQJQJVmuAA2ppPtgWBjd/zd+xXce0I4YOgHzxneesJ4kbq00xXQvh+9vJeATjelvPoIiyVnkIwXRnx6/ZgUG3gEaFemkPnzaECn0Jt8gi9vP7rReptDiEzQp5Z7OkavJF6NZcFTJsbNhmSqOmsjFx3WkWX9U2UH4FGlWHxPqde/yS6HlZwfuXFSDbLFVsScVfNzVrwrelPQ2kVj/QhpaomgxaTYHrFgZrr4Fyyr9rnZuiAOuICkz3D368oiswNlsF+u41yr7MmzpPkvfAP/nh7yqRAd4pP8MpH/TGATW+PtCZaaGtPI7Awrp0e/ND8pa5N2/GvCZMUH63eLJGCwyKmWHJgQpanpIZsuPPOYwRGRucJdfh1SaUwINuwIPrupX/0zAY1ijaqILK7x8YQXhAER4Rtl2TYtQ3A3ek+4Pq0un1J5Ej17sb9asKatlDqHC5L40f7Sl+K3LpHzDEWnXSvYNHW4qE0S+lVJ1SewTnFgfE8ZMu6QRtnVPYG8vbMT+CZ+MHxmYS6+pZIyqnO5oPKNSA0OoUyEYTZemQvWaDdGqX7ikQhTpApd+5kAp+2PqwRNTZUVFWxIU5eHvr0tKEsnOBlAn+rRU4alHQ/u67EYqzRyNgDmRiO0cZ0mG+Nroc8HxnA0Pd5qG1rv2NGhm4YOP9b/bwy9rlPtQPQX2YR94Cia7UYHwQTA1vl9fr8+zWBWQ9wiuw1eUG3b/stDJXMVbFd5gjEUBt4prQ19uoczYlJ0eUA3AV6BvTZi0x/LyigFmMZQfZGO/AzfoaM5KZHe/LTrjSUvmT0daNtjZHDLeoRnTw+xpB5Esmo+umo85b7MLhZwo5PkSlZfHagbxIbVGKG8f2Ob8eQmz45q3aXtZsTeoKe3N3ecMebyu2iIdX78ZT687ph0f+PAqeToyvWBHZMqydFFurFId08mGa24Xm4CfjFQAZvPVv5P5Je+vdWZfMKzPLU5XfoWSKEe4t7gCoQQceeNKJzdVCAYxay6TCrwX7cVzJucJ6qwG4lk8o5TZyqI7vfd7cPc3H6K6wq1AtUkRh9ftEGqKJChuvxOaiCFN4Th0XF/GEr86FgrvaW+hDKL68JNmZplrWa6Jst8qNnOpcV/J0KAwR+FMznntVc/765/aJvs1F18Vf0SV8RTLi7okfKQYDW8Stb8pYPnkJ2/uyUmzSS9d+qgDgBfSe/kiGUd2a7HZ+D2Qj3X/kGKRoTNNVJEow4hddtlLKzNM1cE5lBGS7r/iWmuC6fz9GMe98kBhPb3J/8xltxflhxK7WKuN9Dx9GaRf0xZbTRTPc8j/BBag8bS/lJjrqKQSearCk7mo3qojAs3fl5yU6T5c7Jsw5KPD1sZvTDmPJQ9nafbrJCJKlyTmeQlGzPhP/FTF6H9Ocw49Qq6bWv1atPgxYbJDsS0XI7X52QuPeuW5/Qn0YV7IXrvgNRvXS8tI3ZsBiSsC+Y14koKF39Klg/fjYvbhUbVVJhvJHTTDTESz9s98pOY3IEIUEw/+fDhNCH50/fbKiaNTm23hrqffdMPBJ8I3M4BMtRyhLquKlJraIwKt5bEwMi/NNGGm27Htagk2SatMaI1GSsPpSG4bA9bpIZeb2O9193fJBuqUEWr9SvQP3zy3YEaDCQxZ4wFDkeE+5eO1IRFyMh3tFAweAGo/wdTkt2EWdHSJ90WK+lehrb1t78aQzK1JhzZZqVTBC99Vc+0+qezisWd38EHMk5wWoLr65R+AZLSjeHncuOA79CCok+DL5vCZtiBA8REMCD1rkmoXFxcmSX8yqKy1AOVquct+IqBi/anXc5eX4DmnR4+68B8d0E9aWWiS+IF6yk8Wxu0FLQ15rG3yZbM6yR15KRs/whrYZIgERXN3pUh11CI5+Y63itBLMlR2nRbvgKi16TX6e5IYVhlZphDtQyS94LMod83cfSx9eqnUzSlLpZSEsBbjqjecNSkjTtm9TvVwmhl5jJFQTyCFTKQeHnABPt6ckRcRNeGSrItcWqFaF44DEA373kII/yB/xwpuE5YwdLhPFNdjx870RS52cqCAcV6UN2VudMrs3erM4uXkqJfmwoG7xfEc8ZWAPr37GBj/RRlRQtdw1TVLhmvezktuleVutYs5QPPmE8602uiutQ7MtK3BiGYZ6tGJWVM0gCWAmEq8KMWUV2uPTSEfeO1r+qWQ5i73qGsm80D/xjI+jJWIo9wfoyChWsvyHEtBoiD+Ap90XoDYUvIjBt0Vq+i4W8f9kR180xLgN2RD6oNNpkVnIRYvoo7/dAVN3Ra51vnXeP7ZdLy/HKaW6GhZaNS0RRQmvTMSfSIlmmMxwtcyTMG4ZkpYl1/s2bCR7cyZYY5q3r0UkuvPEwn5huvspbaKaLYCtV81SD6faJfY2oxjeKO3zADoLBjRVRWM2t1eLyx9zVLa/jQ18A4u0xiViVM/+SIQsH7J28wUexY+Iv3Y+4AlCjI0ZwzEwmmChEwhFVFraECHa1uV0zOMvB19wZCvgJ0VI8SbCbbbHrpVhGkX1rrezaWqjLAYPfXRYp7MbVW9g3+Iny7gGTA6XqzW09I1Qs3KWC/i5LtIqOb0Z1iPkbO5+HPqD6HyseCH8rPT9yhkK3zIGhOI72a+ov9j3uJVGNMcH8nBKo6/6qqmhC+aSbwHkDS0VnuG/ppGStYibMlAFl7NbpC8x/bCm9dIt48OuU9Jw5nAo//Y/qI/ml4AVH9XVCos+EUdRIdpeIODTGsvMpO1hg0YvS7jWmfaCSe1kHRRYsegDzxMqsd9jWECVtXzBH6UidnTBQa6NN2wd8vU/tjqfmHL4+Ki5wh72jc/NCCf1u3RurmDMJS25lLRAcsxfLoMlRgTRdNvJyqNSqsP+IZoqwoJEaVfdfpCW9p3627oUdjAOzTIBjXr/IVK31tIGmBUFYP7bpVkoPl++NgRwFpW7+zeml1l5hkJ1Glm6wZOhi3WtKhuXDZRxykV6u4ctUd++bJ5kOzHmhfHZCjpcKNVfHESYZgbek0uftDffGQFkz5r+5WavH4AT/83IfiRwtGE//SE/4UEUx3w078EZfn0GRsBAet/AHfesKSkEQAA"
)

func TestMPCGoldenAndMultiFile(t *testing.T) {
	f := &Format{}

	gData := testutil.DecodeGzipBase64(t, mpcGoldenB64)
	gr := bytes.NewReader(gData)
	if pr := f.Probe(gr, int64(len(gData))); pr.Confidence != format.ConfidenceExact {
		t.Fatalf("Probe(golden) = %+v, want Exact", pr)
	}
	sink := testutil.NewMemorySink()
	if err := f.Extract(gr, int64(len(gData)), sink, format.ExtractOptions{}); err != nil {
		t.Fatalf("Extract(golden) error: %v", err)
	}
	if string(sink.Files["0"]) != "MPC" {
		t.Fatalf("golden '0' = %q, want MPC", string(sink.Files["0"]))
	}

	allData := testutil.DecodeGzipBase64(t, mpcAllB64)
	ar := bytes.NewReader(allData)
	if pr := f.Probe(ar, int64(len(allData))); pr.Confidence != format.ConfidenceExact || pr.Variant != "MPC v3.00" {
		t.Fatalf("Probe(all) = %+v, want Exact MPC v3.00", pr)
	}
	entries, err := f.List(ar, int64(len(allData)), format.ExtractOptions{})
	if err != nil || len(entries) != 6 {
		t.Fatalf("List(all) = (%d entries, %v), want 6", len(entries), err)
	}
	sink = testutil.NewMemorySink()
	if err := f.Extract(ar, int64(len(allData)), sink, format.ExtractOptions{}); err != nil {
		t.Fatalf("Extract(all) error: %v", err)
	}
	wantSHA := map[string]string{
		"AAA.TXT":   "70d3bf8b",
		"BIG.TXT":   "def68033",
		"EMPTY.BIN": "e3b0c442",
		"HELLO.TXT": "abfb20ce",
		"RAND.BIN":  "3b6b6de4",
		"TINY.TXT":  "ade09975",
	}
	for name, want := range wantSHA {
		got, ok := sink.Files[name]
		if !ok {
			t.Fatalf("missing extracted file %q", name)
		}
		h := sha256.Sum256(got)
		if hex.EncodeToString(h[:4]) != want {
			t.Errorf("file %q sha256 = %s, want %s", name, hex.EncodeToString(h[:4]), want)
		}
	}
}

func TestMPCCorruptionAndTruncation(t *testing.T) {
	f := &Format{}
	data := testutil.DecodeGzipBase64(t, mpcGoldenB64)

	corrupt := append([]byte(nil), data...)
	corrupt[len(corrupt)-1] ^= 0xFF
	if err := f.Extract(bytes.NewReader(corrupt), int64(len(corrupt)), testutil.NewMemorySink(), format.ExtractOptions{}); err == nil {
		t.Fatalf("expected error on corrupted payload")
	}

	for n := 0; n < len(data); n++ {
		r := bytes.NewReader(data[:n])
		_ = f.Probe(r, int64(n))
		_, _ = f.List(r, int64(n), format.ExtractOptions{})
		_ = f.Extract(r, int64(n), testutil.NewMemorySink(), format.ExtractOptions{})
	}
}
