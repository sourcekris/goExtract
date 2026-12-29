package main

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
)

func winToWSLPath(p string) string {
	abs, err := filepath.Abs(p)
	if err == nil {
		p = abs
	}
	p = filepath.ToSlash(p)
	if len(p) >= 2 && p[1] == ':' {
		drive := strings.ToLower(p[:1])
		return "/mnt/" + drive + p[2:]
	}
	return p
}

func runWSL(script string) error {
	cmd := exec.Command("wsl", "-d", "kali-linux", "--", "bash", "-c", script)
	out, err := cmd.CombinedOutput()
	if err != nil {
		return fmt.Errorf("wsl error: %w\n%s", err, string(out))
	}
	return nil
}

func runGenWSL(corpusDir string) error {
	cs, err := OpenCorpusStore(corpusDir)
	if err != nil {
		return err
	}
	profiles := BuildPayloadProfiles()
	workRoot := filepath.Join(corpusDir, "work", "wsl_gen")
	_ = os.RemoveAll(workRoot)
	if err := os.MkdirAll(workRoot, 0o755); err != nil {
		return err
	}
	defer os.RemoveAll(workRoot)

	// Materialize all 8 profiles into workRoot/payloads/<name>/
	payDir := filepath.Join(workRoot, "payloads")
	for name, prof := range profiles {
		if _, err := prof.WriteToDir(filepath.Join(payDir, name)); err != nil {
			return err
		}
	}
	outDir := filepath.Join(workRoot, "out")
	_ = os.MkdirAll(outDir, 0o755)

	// Build one batched bash script so WSL only starts ONCE!
	wPay := winToWSLPath(payDir)
	wOut := winToWSLPath(outDir)

	type jobSpec struct {
		file      string
		fmtID     string
		kind      string
		variant   string
		profile   string
		matchMode string
		cmd       string
	}
	var jobs []jobSpec

	singleNames := []string{"tiny", "ascii_text", "highly_compressible", "binary_structured", "incompressible"}
	flatNames := []string{"tiny", "ascii_text", "highly_compressible", "binary_structured", "incompressible", "multi_flat"}
	allMulti := []string{"tiny", "ascii_text", "highly_compressible", "binary_structured", "incompressible", "multi_flat", "multi_nested"}

	// 1. ARC (gsarc) — real Unix arc 5.21q (Store, Pack, Crunch/Squash)
	for _, pn := range flatNames {
		jobs = append(jobs,
			jobSpec{
				file: fmt.Sprintf("arc_def_%s.arc", pn), fmtID: "gsarc", kind: "native", variant: "arc-default", profile: pn, matchMode: "basename",
				cmd: fmt.Sprintf(`cd "%s/%s" && arc a "%s/arc_def_%s.arc" * >/dev/null 2>&1 || true`, wPay, pn, wOut, pn),
			},
			jobSpec{
				file: fmt.Sprintf("arc_store_%s.arc", pn), fmtID: "gsarc", kind: "native", variant: "arc-store", profile: pn, matchMode: "basename",
				cmd: fmt.Sprintf(`cd "%s/%s" && arc as "%s/arc_store_%s.arc" * >/dev/null 2>&1 || true`, wPay, pn, wOut, pn),
			},
		)
	}

	// 2. JLHA (lhark) — real LHA (-lh0- & -lh5-)
	for _, pn := range allMulti {
		jobs = append(jobs,
			jobSpec{
				file: fmt.Sprintf("lha_lh5_%s.lzh", pn), fmtID: "lhark", kind: "native", variant: "jlha-lh5", profile: pn, matchMode: "exact",
				cmd: fmt.Sprintf(`cd "%s/%s" && jlha a "%s/lha_lh5_%s.lzh" * >/dev/null 2>&1 || true`, wPay, pn, wOut, pn),
			},
			jobSpec{
				file: fmt.Sprintf("lha_lh0_%s.lzh", pn), fmtID: "lhark", kind: "native", variant: "jlha-lh0", profile: pn, matchMode: "exact",
				cmd: fmt.Sprintf(`cd "%s/%s" && jlha a -0 "%s/lha_lh0_%s.lzh" * >/dev/null 2>&1 || true`, wPay, pn, wOut, pn),
			},
		)
	}

	// 3. MSCompress (SZDD) — real Linux mscompress (skip 5-byte tiny: Linux mscompress 0.4-10 corrupts <16B inputs)
	for _, pn := range singleNames {
		if pn == "tiny" {
			continue
		}
		f := profiles[pn].Files[0].RelPath
		jobs = append(jobs, jobSpec{
			file: fmt.Sprintf("ms_%s.szdd", pn), fmtID: "mscompress", kind: "native", variant: "wsl-mscompress", profile: pn, matchMode: "single_content",
			cmd: fmt.Sprintf(`cp "%s/%s/%s" /tmp/ms_in && mscompress /tmp/ms_in >/dev/null 2>&1 && mv /tmp/ms_in_ "%s/ms_%s.szdd" || true; rm -f /tmp/ms_in /tmp/ms_in_`, wPay, pn, f, wOut, pn),
		})
	}

	// 4. NuLib2 (nufx) — real Apple II ShrinkIt (.shk: LZW/2 & Store, flat & recursive nested)
	for _, pn := range allMulti {
		addFlags := "a"
		storeFlags := "au"
		matchMode := "basename"
		if pn == "multi_nested" {
			addFlags = "ar"
			storeFlags = "aur"
			matchMode = "exact"
		}
		jobs = append(jobs,
			jobSpec{
				file: fmt.Sprintf("nufx_lzw_%s.shk", pn), fmtID: "nufx", kind: "native", variant: "nulib2-lzw2", profile: pn, matchMode: matchMode,
				cmd: fmt.Sprintf(`cd "%s/%s" && nulib2 %s "%s/nufx_lzw_%s.shk" * >/dev/null 2>&1 || true`, wPay, pn, addFlags, wOut, pn),
			},
			jobSpec{
				file: fmt.Sprintf("nufx_store_%s.shk", pn), fmtID: "nufx", kind: "native", variant: "nulib2-store", profile: pn, matchMode: matchMode,
				cmd: fmt.Sprintf(`cd "%s/%s" && nulib2 %s "%s/nufx_store_%s.shk" * >/dev/null 2>&1 || true`, wPay, pn, storeFlags, wOut, pn),
			},
		)
	}

	// 5. UUencode (uue) — real GNU sharutils uuencode
	for _, pn := range singleNames {
		f := profiles[pn].Files[0].RelPath
		jobs = append(jobs, jobSpec{
			file: fmt.Sprintf("uue_%s.uue", pn), fmtID: "uue", kind: "native", variant: "gnu-uuencode", profile: pn, matchMode: "basename",
			cmd: fmt.Sprintf(`uuencode "%s/%s/%s" "%s" > "%s/uue_%s.uue" 2>/dev/null || true`, wPay, pn, f, f, wOut, pn),
		})
	}

	// 6. Standard Unix/stdlib native formats (zip, tar, gzip/tar.gz, bzip2/tar.bz2, xz/tar.xz, compress/tar.Z, cpio, ar)
	txtFile := wPay + "/ascii_text/STORY.TXT"
	stdJobs := []jobSpec{
		// Single-file compressed streams
		{file: "std_plain.gz", fmtID: "gzip", kind: "native", variant: "wsl-gzip", profile: "ascii_text", matchMode: "single_content",
			cmd: fmt.Sprintf(`gzip -c "%s" > "%s/std_plain.gz" || true`, txtFile, wOut)},
		{file: "std_plain.bz2", fmtID: "bzip2", kind: "native", variant: "wsl-bzip2", profile: "ascii_text", matchMode: "single_content",
			cmd: fmt.Sprintf(`bzip2 -c "%s" > "%s/std_plain.bz2" || true`, txtFile, wOut)},
		{file: "std_plain.xz", fmtID: "xz", kind: "native", variant: "wsl-xz", profile: "ascii_text", matchMode: "single_content",
			cmd: fmt.Sprintf(`xz -c "%s" > "%s/std_plain.xz" || true`, txtFile, wOut)},
		{file: "std_plain.Z", fmtID: "compress", kind: "native", variant: "wsl-compress", profile: "ascii_text", matchMode: "single_content",
			cmd: fmt.Sprintf(`compress -c "%s" > "%s/std_plain.Z" || true`, txtFile, wOut)},
		{file: "std_plain.lz", fmtID: "lzip", kind: "native", variant: "wsl-lzip", profile: "ascii_text", matchMode: "single_content",
			cmd: fmt.Sprintf(`lzip -c "%s" > "%s/std_plain.lz" || true`, txtFile, wOut)},
		// Raw TAR (USTAR nested + V7 flat)
		{file: "std_ustar.tar", fmtID: "tar", kind: "native", variant: "wsl-tar-ustar-nested", profile: "multi_nested", matchMode: "exact",
			cmd: fmt.Sprintf(`cd "%s/multi_nested" && tar --format=ustar -cf "%s/std_ustar.tar" . 2>/dev/null || true`, wPay, wOut)},
		{file: "std_v7.tar", fmtID: "tar", kind: "native", variant: "wsl-tar-v7-nested", profile: "multi_nested", matchMode: "exact",
			cmd: fmt.Sprintf(`cd "%s/multi_nested" && tar --format=v7 -cf "%s/std_v7.tar" . 2>/dev/null || true`, wPay, wOut)},
		// Compound compressed TARs (nested, single-step extraction!)
		{file: "std_nested.tar.gz", fmtID: "gzip", kind: "native", variant: "wsl-tar-gz-nested", profile: "multi_nested", matchMode: "exact",
			cmd: fmt.Sprintf(`cd "%s/multi_nested" && tar -czf "%s/std_nested.tar.gz" . 2>/dev/null || true`, wPay, wOut)},
		{file: "std_nested.tar.bz2", fmtID: "bzip2", kind: "native", variant: "wsl-tar-bz2-nested", profile: "multi_nested", matchMode: "exact",
			cmd: fmt.Sprintf(`cd "%s/multi_nested" && tar -cjf "%s/std_nested.tar.bz2" . 2>/dev/null || true`, wPay, wOut)},
		{file: "std_nested.tar.xz", fmtID: "xz", kind: "native", variant: "wsl-tar-xz-nested", profile: "multi_nested", matchMode: "exact",
			cmd: fmt.Sprintf(`cd "%s/multi_nested" && tar -cJf "%s/std_nested.tar.xz" . 2>/dev/null || true`, wPay, wOut)},
		{file: "std_nested.tar.Z", fmtID: "compress", kind: "native", variant: "wsl-tar-Z-nested", profile: "multi_nested", matchMode: "exact",
			cmd: fmt.Sprintf(`cd "%s/multi_nested" && tar -cf - . 2>/dev/null | compress -c > "%s/std_nested.tar.Z" || true`, wPay, wOut)},
		{file: "std_nested.tar.lz", fmtID: "lzip", kind: "native", variant: "wsl-tar-lz-nested", profile: "multi_nested", matchMode: "exact",
			cmd: fmt.Sprintf(`cd "%s/multi_nested" && tar -cf - . 2>/dev/null | lzip -c > "%s/std_nested.tar.lz" || true`, wPay, wOut)},
		// ZIP (nested)
		{file: "std_nested.zip", fmtID: "zip", kind: "native", variant: "wsl-zip-nested", profile: "multi_nested", matchMode: "exact",
			cmd: fmt.Sprintf(`cd "%s/multi_nested" && zip -qr "%s/std_nested.zip" . 2>/dev/null || true`, wPay, wOut)},
		// CPIO (newc + odc, nested)
		{file: "std_newc.cpio", fmtID: "cpio", kind: "native", variant: "wsl-cpio-newc-nested", profile: "multi_nested", matchMode: "exact",
			cmd: fmt.Sprintf(`cd "%s/multi_nested" && find . -mindepth 1 | cpio -o -H newc --quiet > "%s/std_newc.cpio" || true`, wPay, wOut)},
		{file: "std_odc.cpio", fmtID: "cpio", kind: "native", variant: "wsl-cpio-odc-nested", profile: "multi_nested", matchMode: "exact",
			cmd: fmt.Sprintf(`cd "%s/multi_nested" && find . -mindepth 1 | cpio -o -H odc --quiet > "%s/std_odc.cpio" || true`, wPay, wOut)},
		// Unix AR (multi_flat)
		{file: "std_flat.a", fmtID: "ar", kind: "native", variant: "wsl-ar-flat", profile: "multi_flat", matchMode: "basename",
			cmd: fmt.Sprintf(`cd "%s/multi_flat" && ar rcs "%s/std_flat.a" * 2>/dev/null || true`, wPay, wOut)},
	}
	jobs = append(jobs, stdJobs...)

	// 7. Real system package controls generated by real Linux tools (negative controls!)
	sysJobs := []struct {
		file, fmtID, cmd string
	}{
		{"sys_real.zst", "zstd", fmt.Sprintf(`zstd -q -c "%s" > "%s/sys_real.zst"`, txtFile, wOut)},
		{"sys_real.lz4", "lz4", fmt.Sprintf(`lz4 -q -c "%s" > "%s/sys_real.lz4"`, txtFile, wOut)},
		{"sys_real.lzo", "lzop", fmt.Sprintf(`lzop -c "%s" > "%s/sys_real.lzo"`, txtFile, wOut)},
		{"sys_real.7z", "7z", fmt.Sprintf(`7z a -bd "%s/sys_real.7z" "%s" >/dev/null 2>&1`, wOut, txtFile)},
	}
	for _, sj := range sysJobs {
		jobs = append(jobs, jobSpec{
			file: sj.file, fmtID: sj.fmtID, kind: "system_package", variant: "wsl-real-" + sj.fmtID, profile: "ascii_text", matchMode: "negative",
			cmd: sj.cmd + " || true",
		})
	}

	var script strings.Builder
	script.WriteString("set +e\n")
	for _, j := range jobs {
		script.WriteString(j.cmd + "\n")
	}
	fmt.Printf("Executing %d WSL packing jobs in a single batch...\n", len(jobs))
	if err := runWSL(script.String()); err != nil {
		return err
	}

	added := 0
	for _, j := range jobs {
		p := filepath.Join(outDir, j.file)
		data, err := os.ReadFile(p)
		if err != nil || len(data) == 0 {
			continue
		}
		src := "gen-wsl"
		var exp map[string]ExpectedFile
		if j.kind == "system_package" {
			src = "neg-system"
		} else {
			exp = profiles[j.profile].ExpectedMap()
		}
		ok, err := cs.Add(data, ManifestEntry{
			ExpectedKind:   j.kind,
			ExpectedFormat: j.fmtID,
			Source:         src,
			Variant:        j.variant,
			PayloadProfile: j.profile,
			MatchMode:      j.matchMode,
			ExpectedFiles:  exp,
		})
		if err == nil && ok {
			added++
		}
	}
	if err := cs.Save(); err != nil {
		return err
	}
	fmt.Printf("gen-wsl complete: +%d archives (total corpus: %d)\n", added, len(cs.Entries()))
	return nil
}
