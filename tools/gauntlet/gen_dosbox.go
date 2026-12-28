package main

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

type dosToolSpec struct {
	fmtID      string
	zipRel     string
	exeName    string
	ext        string
	needsScan  bool // uses SCANCODE.COM for "Press" prompt (e.g. AIN)
	needsC     bool // mounts C: temp drive (e.g. ESP)
	singleOnly bool
	headerless bool
	matchMode  string // default "basename"
	// Optional nested subdirectory packing recipes (empirically verified per DOS archiver).
	// Supports {out}, {job}, {relfiles}, and {eachfile:<template with {file}>}.
	nestedVariants []dosVariant
	nestedProfile  string // default "multi_nested"
	nestedMatch    string // default "exact" ("suffix" for ACB/DWC/MDCD)
	nestedSubRoot  string // if set (e.g. "DATA"), materialize files under subDir/<nestedSubRoot>/
	// buildCmd returns the DOS command line inside E:\<jobdir> where D: has the tool
	// and files are either singleFile or *.* (for multi_flat).
	variants []dosVariant
}

type dosVariant struct {
	tag string
	// cmdTemplate supports {exe}, {out}, {in} (single filename or *.*)
	cmdTemplate string
}

func dosToolCatalog() []dosToolSpec {
	std := func(id, zipRel, exe, ext, tmpl string, extra ...dosVariant) dosToolSpec {
		vs := []dosVariant{{tag: "def", cmdTemplate: tmpl}}
		vs = append(vs, extra...)
		return dosToolSpec{
			fmtID: id, zipRel: zipRel, exeName: exe, ext: ext, matchMode: "basename", variants: vs,
		}
	}
	withNested := func(sp dosToolSpec, nestedCmd string, extra ...dosVariant) dosToolSpec {
		sp.nestedVariants = append([]dosVariant{{tag: "nested", cmdTemplate: nestedCmd}}, extra...)
		sp.nestedProfile = "multi_nested"
		sp.nestedMatch = "exact"
		return sp
	}
	withNestedOpts := func(sp dosToolSpec, profile, matchMode, subRoot, nestedCmd string) dosToolSpec {
		sp.nestedVariants = []dosVariant{{tag: "nested", cmdTemplate: nestedCmd}}
		sp.nestedProfile = profile
		sp.nestedMatch = matchMode
		sp.nestedSubRoot = subRoot
		return sp
	}
	return []dosToolSpec{
		withNestedOpts(
			std("acb", `dos\acb\acb_200c.zip`, "ACB.EXE", "acb", "D:ACB b {out} {in}"),
			"multi_nested_unique", "suffix", "DATA", `D:ACB b OUT E:\{job}\DATA`,
		),
		withNested(dosToolSpec{
			fmtID: "ain", zipRel: `dos\ain\ain232.zip`, exeName: "AIN.EXE", ext: "ain", needsScan: true, matchMode: "basename",
			variants: []dosVariant{
				{tag: "m1", cmdTemplate: `D:SCANCODE WaitForText 25,1 "Press","y"` + "\r\nD:AIN a -m1 {out} {in}"},
				{tag: "m3", cmdTemplate: `D:SCANCODE WaitForText 25,1 "Press","y"` + "\r\nD:AIN a -m3 {out} {in}"},
				{tag: "m4", cmdTemplate: `D:SCANCODE WaitForText 25,1 "Press","y"` + "\r\nD:AIN a -m4 {out} {in}"},
			},
		}, `D:SCANCODE WaitForText 25,1 "Press","y"`+"\r\nD:AIN a -r -m1 {out} *.*"),
		withNested(std("amg", `dos\amg\amgc22.zip`, "AMGC.EXE", "amg", "D:AMGC a {out} {in}",
			dosVariant{"ms", "D:AMGC a -ms {out} {in}"},
			dosVariant{"mm", "D:AMGC a -mm {out} {in}"},
		), "D:AMGC a -r {out} *.*"),
		withNested(std("ar7", `dos\ar7\ar712.zip`, "AR7.EXE", "ar7", "D:AR7 a {out} {in}"), "D:AR7 a {out} {relfiles}"),
		std("arg", `dos\arg\arg.zip`, "ARG.EXE", "arg", "D:ARG a {out} {in}"),
		withNested(std("arh", `dos\arh\squash.zip`, "SQUASH.EXE", "arh", "D:SQUASH a {out} {in}"), "D:SQUASH a {out} *.* -r"),
		withNested(std("arhangel", `dos\arhangel\arh140.zip`, "ARHANGEL.EXE", "lg", "D:ARHANGEL a {out} {in}"), "D:ARHANGEL a -r {out} *.*"),
		withNested(std("arq", `dos\arq\arq32.zip`, "ARQ.EXE", "arq", "D:ARQ -a {out} {in}"), "D:ARQ -as {out} *.*"),
		std("arx", `dos\arx\arx100.zip`, "ARX.EXE", "arx", "D:ARX a {out} {in}"),
		std("blink", `dos\blink\blink.zip`, "BLINK.EXE", "bli", "D:BLINK a {out} {in}"),
		withNested(std("bsa", `dos\bsa\bsa.zip`, "BSA.EXE", "bsa", "D:BSA a {out} {in}"), "D:BSA a -r {out} *.*"),
		withNested(std("car", `dos\car\car150.zip`, "CAR.EXE", "car", "D:CAR a {out} {in}"), "D:CAR a -r {out} *.*"),
		withNestedOpts(
			std("dwc", `dos\dwc\dwc-a510.zip`, "DWC.EXE", "dwc", "D:DWC a {out} {in}"),
			"multi_nested_unique", "suffix", "", "D:DWC ar {out} {relfiles}",
		),
		withNested(std("eri", `dos\eri\eri51fre.zip`, "ERI.EXE", "eri", "D:ERI a {out} {in}"), "D:ERI a -r {out} *.*"),
		withNested(dosToolSpec{
			fmtID: "esp", zipRel: `dos\esp\esp_v192.zip`, exeName: "ESP.EXE", ext: "esp", needsC: true, matchMode: "basename",
			variants: []dosVariant{
				{tag: "def", cmdTemplate: "D:ESP {out} {in}"},
				{tag: "m4", cmdTemplate: "D:ESP /m4 {out} {in}"},
			},
		}, "D:ESP /r {out} *.*"),
		withNested(std("gsarc", `dos\gsarc\pak251.zip`, "PAK.EXE", "pak", "D:PAK a {out} {in}",
			dosVariant{"crush", "D:PAK a /C {out} {in}"},
			dosVariant{"store", "D:PAK a /S {out} {in}"},
		), "D:PAK a /I /P {out} *.*"),
		withNested(std("ha", `dos\ha\ha0999.zip`, "HA.EXE", "ha", "D:HA a {out} {in}",
			dosVariant{"asc", "D:HA a21 {out} {in}"},
			dosVariant{"hsc", "D:HA a22 {out} {in}"},
		), "D:HA ar {out} *.*"),
		std("hap", `dos\hap\HAP300.ZIP`, "HAP3.EXE", "hap", "D:HAP3 a {out} {in}"),
		withNestedOpts(
			std("hyp", `dos\hyp\HYPER2_6.ZIP`, "HYPER.EXE", "hyp", "D:HYPER -a {out} {in}"),
			"multi_nested_nonempty", "exact", "", "D:HYPER -a -r -p {out} *.*",
		),
		std("jar", `dos\jar\jarcs094.zip`, "JARCS.EXE", "jar", "D:JARCS A {out} {in}"),
		std("jrc", `dos\jrc\JRC110.ZIP`, "JRC.EXE", "jrc", "D:JRC {out} {in}"),
		withNested(std("lhark", `dos\lhark\lhark04d.zip`, "LHARK.EXE", "lzh", "D:LHARK a {out} {in}",
			dosVariant{"c0", "D:LHARK a -c0 {out} {in}"},
			dosVariant{"c5", "D:LHARK a -c5 {out} {in}"},
		), "D:LHARK a -r -p {out} *.*"),
		withNested(std("lim", `dos\lim\LIMIT12.ZIP`, "LIMIT.EXE", "lim", "D:LIMIT a {out} {in}"), "D:LIMIT a -r -s {out} *.*"),
		withNested(std("lzs", `dos\lzs\LARC333.ZIP`, "LARC.EXE", "lzs", "D:LARC a {out} {in}"), "D:LARC a {out} {relfiles}"),
		{
			fmtID: "lzw", zipRel: `dos\lzw\lzw.zip`, exeName: "LZWCOM.EXE", ext: "lzw",
			singleOnly: true, headerless: true, matchMode: "single_content",
			variants: []dosVariant{{tag: "def", cmdTemplate: "D:LZWCOM {in} {out}"}},
		},
		withNestedOpts(
			std("mdcd", `dos\mdcd\MDCD10.ZIP`, "MDCD.EXE", "md", "D:MDCD C {in} {out}"),
			"multi_nested_unique", "suffix", "", "{eachfile:D:MDCD C {file} {out}}",
		),
		std("micrognosis", `dos\micrognosis\MAR10.ZIP`, "MAR.EXE", "mar", "D:MAR a {out} {in}"),
		std("mpc", `dos\mpc\mpc3_00.zip`, "MPC.EXE", "mp3", "D:MPC {out} {in}"),
		std("xie", `dos\msxie\msxie140.zip`, "MSXIE.COM", "xie", "D:MSXIE a {out} {in}"),
		{
			fmtID: "nsk", zipRel: `dos\nsk\nsk50.zip`, exeName: "NSK.EXE", ext: "nsk",
			singleOnly: true, matchMode: "basename",
			variants: []dosVariant{{tag: "def", cmdTemplate: "D:NSK {in} /T:{out}"}},
		},
		withNested(std("pft", `dos\pak\FINISH26.ZIP`, "PACKER.EXE", "pft", "D:PACKER {out} {in}"), "D:PACKER {out} *.* /S"),
		std("paq", `dos\paq\pak1_0.zip`, "OPAQ.EXE", "paq", "D:OPAQ a {out} {in}"),
		{
			fmtID: "put", zipRel: `dos\put\put347.zip`, exeName: "PUT.EXE", ext: "put",
			singleOnly: true, matchMode: "basename",
			variants: []dosVariant{{tag: "def", cmdTemplate: "D:PUT {in} {out} QUIET"}},
		},
		withNested(std("q", `dos\q\quant097.zip`, "PAQ.EXE", "q", "D:PAQ {out} {in}"), "D:PAQ -r -p {out} *.*"),
		withNestedOpts(
			std("rax", `dos\rax\rax_102.zip`, "RAX.EXE", "rax", "D:RAX a {out} {in}"),
			"multi_nested_nonempty", "exact", "", "D:RAX a {out} *.*\r\nD:RAX a {out} SUBA\\*.*\r\nD:RAX a {out} SUBB\\DEEP\\*.*",
		),
		withNested(std("rkv", `dos\rkv\rkv192b1.zip`, "RKIVE.EXE", "rkv", "D:RKIVE {out} {in}",
			dosVariant{"mf1", "D:RKIVE -mf1 {out} {in}"},
			dosVariant{"mb1", "D:RKIVE -mb1 {out} {in}"},
		), "D:RKIVE -mf1 -r {out} *.*"),
		withNested(std("sar", `dos\sar\sar1.zip`, "SAR.EXE", "sar", "D:SAR a {out} {in}"), "D:SAR a {out} {relfiles}"),
		withNested(std("sky", `dos\sky\sky115.zip`, "SKY.EXE", "sky", "D:SKY a {out} {in}"), "D:SKY a -r {out} *.*"),
		withNested(std("sqz", `dos\sqz\sqz1084.zip`, "SQZ.EXE", "sqz", "D:SQZ a {out} {in}"), "D:SQZ a /sp0 {out} *.*"),
		{
			fmtID: "tsc", zipRel: `dos\tsc\tscomp.zip`, exeName: "TSCOMP.EXE", ext: "tsc",
			singleOnly: true, matchMode: "basename",
			variants: []dosVariant{{tag: "def", cmdTemplate: "D:TSCOMP {in} {out}"}},
		},
		withNested(std("uc", `dos\uc\uc237b.zip`, "UC.EXE", "uc2", "D:UC a {out} {in}"), "D:UC a -s {out} *.*"),
		withNested(std("x", `dos\x\x1dos95a.zip`, "X1DOS.EXE", "x", "D:X1DOS a {out} {in}"), "D:X1DOS ar {out} *.*"),
		withNested(std("yac", `dos\yac\yac102.zip`, "YAC.EXE", "yac", "D:YAC a {out} {in}"), "D:YAC a -r {out} *.*"),
		std("zar", `dos\zar\zip_ar26.zip`, "ZIP.EXE", "zar", "D:ZIP {out} {in}"),
		withNested(std("zet", `dos\zet\zet010.zip`, "ZET.EXE", "zet", "D:ZET a {out} {in}"),
			"D:ZET a -rp {out}",
			dosVariant{"nested-solid", "D:ZET a -rp -g {out}"},
		),
		std("zpk", `dos\zpk\ZILITE.ZIP`, "PACK.EXE", "zpk", "D:PACK a {out} {in}"),
	}
}

func runGenDOSBox(corpusDir, uniDir, dosboxPath string) error {
	if _, err := os.Stat(dosboxPath); err != nil {
		return fmt.Errorf("DOSBox not found at %s: %w", dosboxPath, err)
	}
	cs, err := OpenCorpusStore(corpusDir)
	if err != nil {
		return err
	}
	profiles := BuildPayloadProfiles()
	toolsRoot := filepath.Join(corpusDir, "work", "tools", "dos")
	stageRoot := filepath.Join(corpusDir, "work", "dos_stage")
	_ = os.RemoveAll(stageRoot)
	if err := os.MkdirAll(stageRoot, 0o755); err != nil {
		return err
	}
	defer os.RemoveAll(stageRoot)

	// Shared DOSBox headless config
	confPath := filepath.Join(stageRoot, "dosbox.conf")
	confText := "[sdl]\noutput=surface\nwindowresolution=320x200\n[cpu]\ncore=dynamic\ncycles=max\n[mixer]\nnosound=true\n[sblaster]\nsbtype=none\n[dosbox]\nmemsize=32\n"
	if err := os.WriteFile(confPath, []byte(confText), 0o644); err != nil {
		return err
	}

	scanSrc := filepath.Join(uniDir, "tools", "SCANCODE.COM")
	scanData, _ := os.ReadFile(scanSrc)

	catalog := dosToolCatalog()
	type batchResult struct {
		fmtID string
		items []struct {
			data  []byte
			entry ManifestEntry
		}
		err error
	}

	// Run up to 4 DOSBox instances concurrently (each packing 5-15 archives in 1 launch!)
	jobs := make(chan dosToolSpec, len(catalog))
	for _, sp := range catalog {
		jobs <- sp
	}
	close(jobs)

	results := make(chan batchResult, len(catalog))
	var wg sync.WaitGroup
	workers := 4
	fmt.Printf("Running batched headless DOSBox packing for %d real DOS archivers (%d parallel instances)...\n", len(catalog), workers)

	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for sp := range jobs {
				br := runOneDOSBoxArchiver(sp, uniDir, toolsRoot, stageRoot, dosboxPath, confPath, scanData, profiles)
				results <- br
			}
		}()
	}
	wg.Wait()
	close(results)

	added := 0
	okTools := 0
	for br := range results {
		if br.err != nil {
			fmt.Printf("  [dosbox] %-11s WARN: %v\n", br.fmtID, br.err)
		}
		cnt := 0
		for _, it := range br.items {
			ok, err := cs.Add(it.data, it.entry)
			if err == nil && ok {
				added++
				cnt++
			}
		}
		if cnt > 0 {
			okTools++
			fmt.Printf("  [dosbox] %-11s +%d archives\n", br.fmtID, cnt)
		}
	}

	if err := cs.Save(); err != nil {
		return err
	}
	fmt.Printf("gen-dosbox complete: +%d archives from %d/%d DOS archivers (total corpus: %d)\n",
		added, okTools, len(catalog), len(cs.Entries()))
	return nil
}

func runOneDOSBoxArchiver(sp dosToolSpec, uniDir, toolsRoot, stageRoot, dosboxPath, confPath string, scanData []byte, profiles map[string]PayloadProfile) (res struct {
	fmtID string
	items []struct {
		data  []byte
		entry ManifestEntry
	}
	err error
}) {
	res.fmtID = sp.fmtID
	toolDir := filepath.Join(toolsRoot, sp.fmtID)
	zp := filepath.Join(uniDir, "toolsdist", sp.zipRel)
	exeAbs, err := extractToolZip(zp, toolDir, sp.exeName)
	if err != nil {
		res.err = err
		return res
	}
	// Mount the directory containing the actual EXE on D: so D:<EXE> always resolves!
	exeDir := filepath.Dir(exeAbs)
	if sp.needsScan && len(scanData) > 0 {
		_ = os.WriteFile(filepath.Join(exeDir, "SCANCODE.COM"), scanData, 0o644)
	}

	workDir := filepath.Join(stageRoot, "run_"+sp.fmtID)
	_ = os.MkdirAll(workDir, 0o755)
	cTmpDir := filepath.Join(workDir, "ctmp")
	_ = os.MkdirAll(cTmpDir, 0o755)

	// Profiles to pack per DOS archiver
	profList := []string{"tiny", "ascii_text", "highly_compressible", "binary_structured", "incompressible"}
	if !sp.singleOnly {
		profList = append(profList, "multi_flat")
	}

	type expectedArc struct {
		subDir    string
		outFile   string
		variant   string
		profile   string
		matchMode string
	}
	var expected []expectedArc
	var bat bytes.Buffer
	bat.WriteString("@echo off\r\n")

	jobIdx := 0
	// Schedule nested subdirectory jobs FIRST so slow DOSBox archivers always finish
	// their nested subdirectory archives before any large flat profiles.
	for _, nv := range sp.nestedVariants {
		pn := sp.nestedProfile
		if pn == "" {
			pn = "multi_nested"
		}
		matchMode := sp.nestedMatch
		if matchMode == "" {
			matchMode = "exact"
		}
		prof := profiles[pn]
		jobIdx++
		subName := fmt.Sprintf("J%02d", jobIdx)
		subDir := filepath.Join(workDir, subName)
		matDir := subDir
		if sp.nestedSubRoot != "" {
			matDir = filepath.Join(subDir, sp.nestedSubRoot)
		}
		if _, err := prof.WriteToDir(matDir); err != nil {
			continue
		}
		outName := fmt.Sprintf("OUT.%s", strings.ToUpper(sp.ext))
		outArg := outName
		if sp.fmtID == "sqz" {
			outArg = "OUT"
		}
		relDOS := make([]string, len(prof.Files))
		for i, pf := range prof.Files {
			relDOS[i] = strings.ReplaceAll(pf.RelPath, "/", `\`)
		}
		tmpl := nv.cmdTemplate
		var cmdBlock string
		if strings.HasPrefix(tmpl, "{eachfile:") && strings.HasSuffix(tmpl, "}") {
			inner := tmpl[len("{eachfile:") : len(tmpl)-1]
			var lines []string
			for _, rf := range relDOS {
				l := strings.ReplaceAll(inner, "{file}", rf)
				l = strings.ReplaceAll(l, "{out}", outArg)
				l = strings.ReplaceAll(l, "{job}", subName)
				lines = append(lines, l)
			}
			cmdBlock = strings.Join(lines, "\r\n")
		} else {
			cmdBlock = strings.ReplaceAll(tmpl, "{out}", outArg)
			cmdBlock = strings.ReplaceAll(cmdBlock, "{job}", subName)
			cmdBlock = strings.ReplaceAll(cmdBlock, "{relfiles}", strings.Join(relDOS, " "))
		}
		fmt.Fprintf(&bat, "E:\r\ncd \\%s\r\n%s\r\n", subName, cmdBlock)
		expected = append(expected, expectedArc{
			subDir:    subDir,
			outFile:   outName,
			variant:   "dos-" + nv.tag,
			profile:   pn,
			matchMode: matchMode,
		})
	}

	for _, v := range sp.variants {
		for _, pn := range profList {
			// For secondary variants, pack 3 representative profiles (ascii, highly_comp, multi_flat) to stay fast
			if v.tag != sp.variants[0].tag && pn != "ascii_text" && pn != "highly_compressible" && pn != "multi_flat" {
				continue
			}
			// Keep slow emulated DOS compressors fast on large payloads (DOSBox emulated CPU!)
			if (sp.fmtID == "acb" || sp.fmtID == "amg" || sp.fmtID == "arh" || sp.fmtID == "rkv" || sp.fmtID == "eri" || sp.fmtID == "arhangel" || sp.fmtID == "hap" || sp.fmtID == "ha" || sp.fmtID == "sky") &&
				(pn == "highly_compressible" || pn == "binary_structured") {
				continue
			}

			jobIdx++
			subName := fmt.Sprintf("J%02d", jobIdx)
			subDir := filepath.Join(workDir, subName)
			prof := profiles[pn]
			if _, err := prof.WriteToDir(subDir); err != nil {
				continue
			}
			outName := fmt.Sprintf("OUT.%s", strings.ToUpper(sp.ext))
			inArg := "*.*"
			if len(prof.Files) == 1 {
				inArg = filepath.Base(prof.Files[0].RelPath)
			} else if sp.fmtID == "jar" {
				names := make([]string, len(prof.Files))
				for i, pf := range prof.Files {
					names[i] = filepath.Base(pf.RelPath)
				}
				inArg = strings.Join(names, " ")
			}
			// SQZ appends .SQZ automatically when given base name
			outArg := outName
			if sp.fmtID == "sqz" {
				outArg = "OUT"
			}
			line := strings.ReplaceAll(v.cmdTemplate, "{out}", outArg)
			line = strings.ReplaceAll(line, "{in}", inArg)

			fmt.Fprintf(&bat, "E:\r\ncd \\%s\r\n%s\r\n", subName, line)
			expected = append(expected, expectedArc{
				subDir:    subDir,
				outFile:   outName,
				variant:   "dos-" + v.tag,
				profile:   pn,
				matchMode: sp.matchMode,
			})
		}
	}
	bat.WriteString("exit\r\n")
	batPath := filepath.Join(workDir, "RUN.BAT")
	if err := os.WriteFile(batPath, bat.Bytes(), 0o644); err != nil {
		res.err = err
		return res
	}

	args := []string{
		"-conf", confPath,
		"-noconsole",
		"-c", fmt.Sprintf(`mount d "%s"`, exeDir),
		"-c", fmt.Sprintf(`mount e "%s"`, workDir),
	}
	if sp.needsC {
		args = append(args, "-c", fmt.Sprintf(`mount c "%s"`, cTmpDir))
	}
	args = append(args, "-c", "e:", "-c", "RUN.BAT")

	timeout := 45 * time.Second
	if sp.fmtID == "ain" || sp.fmtID == "rkv" || sp.fmtID == "esp" || sp.fmtID == "uc" {
		timeout = 75 * time.Second
	}
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, dosboxPath, args...)
	cmd.Env = append(os.Environ(), "SDL_VIDEODRIVER=dummy", "SDL_AUDIODRIVER=dummy")
	_ = cmd.Run()

	for _, exp := range expected {
		// Find output file (case-insensitive)
		entries, err := os.ReadDir(exp.subDir)
		if err != nil {
			continue
		}
		var foundPath string
		for _, de := range entries {
			if strings.EqualFold(de.Name(), exp.outFile) {
				foundPath = filepath.Join(exp.subDir, de.Name())
				break
			}
		}
		if foundPath == "" {
			continue
		}
		data, err := os.ReadFile(foundPath)
		if err != nil || len(data) == 0 {
			continue
		}
		origName := ""
		if sp.headerless {
			origName = "payload." + sp.ext
		}
		res.items = append(res.items, struct {
			data  []byte
			entry ManifestEntry
		}{
			data: data,
			entry: ManifestEntry{
				ExpectedKind:   "native",
				ExpectedFormat: sp.fmtID,
				Source:         "gen-dosbox",
				Variant:        exp.variant,
				PayloadProfile: exp.profile,
				OriginalName:   origName,
				Headerless:     sp.headerless,
				MatchMode:      exp.matchMode,
				ExpectedFiles:  profiles[exp.profile].ExpectedMap(),
			},
		})
	}
	if len(res.items) == 0 {
		res.err = fmt.Errorf("produced 0 archives")
	}
	return res
}
