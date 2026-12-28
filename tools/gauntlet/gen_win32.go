package main

import (
	"archive/zip"
	"context"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"
)

// extractToolZip unpacks zipPath into destDir (flat or preserving subdirs) and
// returns the path to the first file matching wantExe (case-insensitive).
func extractToolZip(zipPath, destDir, wantExe string) (string, error) {
	if err := os.MkdirAll(destDir, 0o755); err != nil {
		return "", err
	}
	zr, err := zip.OpenReader(zipPath)
	if err != nil {
		return "", err
	}
	defer zr.Close()

	var found string
	for _, f := range zr.File {
		if f.FileInfo().IsDir() {
			continue
		}
		clean := filepath.Clean(f.Name)
		if clean == "." || clean == ".." || strings.HasPrefix(clean, ".."+string(filepath.Separator)) || filepath.IsAbs(clean) || filepath.VolumeName(clean) != "" {
			continue
		}
		dst := filepath.Join(destDir, clean)
		if err := os.MkdirAll(filepath.Dir(dst), 0o755); err != nil {
			return "", err
		}
		rc, err := f.Open()
		if err != nil {
			return "", err
		}
		out, err := os.Create(dst)
		if err != nil {
			rc.Close()
			return "", err
		}
		_, err = io.Copy(out, rc)
		out.Close()
		rc.Close()
		if err != nil {
			return "", err
		}
		if strings.EqualFold(filepath.Base(dst), wantExe) && found == "" {
			found = dst
		}
	}
	if found == "" {
		// Also check direct copy if zip didn't have exact case
		_ = filepath.Walk(destDir, func(p string, info os.FileInfo, err error) error {
			if err == nil && !info.IsDir() && strings.EqualFold(info.Name(), wantExe) && found == "" {
				found = p
			}
			return nil
		})
	}
	if found == "" {
		return "", fmt.Errorf("exe %q not found in %s", wantExe, zipPath)
	}
	return found, nil
}

func runWin32Cmd(workDir string, timeout time.Duration, exe string, args ...string) error {
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, exe, args...)
	cmd.Dir = workDir
	cmd.Stdin = nil
	out, err := cmd.CombinedOutput()
	if err != nil {
		return fmt.Errorf("%s %v failed: %w (%s)", filepath.Base(exe), args, err, truncateStr(string(out), 160))
	}
	return nil
}

func runGenWin32(corpusDir, uniDir string) error {
	cs, err := OpenCorpusStore(corpusDir)
	if err != nil {
		return err
	}
	profiles := BuildPayloadProfiles()
	toolsRoot := filepath.Join(corpusDir, "work", "tools", "win32")
	stageRoot := filepath.Join(corpusDir, "work", "win32_stage")
	_ = os.RemoveAll(stageRoot)
	if err := os.MkdirAll(stageRoot, 0o755); err != nil {
		return err
	}
	defer os.RemoveAll(stageRoot)

	type win32ToolSpec struct {
		fmtID   string
		zipRel  string
		exeName string
	}
	toolSpecs := map[string]win32ToolSpec{
		"caz": {"caz", `win32\caz\cazipxp.zip`, "Cazipxp.exe"},
		"imp": {"imp", `win32\imp\imp112.zip`, "imp.exe"},
		"lza": {"lza", `win32\lza\lza101.zip`, "LZA32.EXE"},
		"sqx": {"sqx", `win32\sqx\sc16.zip`, "sqc.exe"},
		"uha": {"uha", `win32\uha\uharc06b.zip`, "UHARC.EXE"},
	}
	exes := make(map[string]string)
	for k, sp := range toolSpecs {
		zp := filepath.Join(uniDir, "toolsdist", sp.zipRel)
		p, err := extractToolZip(zp, filepath.Join(toolsRoot, k), sp.exeName)
		if err != nil {
			fmt.Printf("  [win32] skip %s: %v\n", k, err)
			continue
		}
		exes[k] = p
	}

	added := 0
	singleNames := []string{"tiny", "ascii_text", "highly_compressible", "binary_structured", "incompressible"}
	multiNames := []string{"tiny", "ascii_text", "highly_compressible", "binary_structured", "incompressible", "multi_flat", "multi_nested"}

	packAndAdd := func(fmtID, variant, profile, matchMode, outName string, fn func(dir string) error) {
		dir := filepath.Join(stageRoot, fmt.Sprintf("%s_%s_%s", fmtID, variant, profile))
		_ = os.RemoveAll(dir)
		_ = os.MkdirAll(dir, 0o755)
		defer os.RemoveAll(dir)

		prof := profiles[profile]
		if _, err := prof.WriteToDir(dir); err != nil {
			return
		}
		if err := fn(dir); err != nil {
			return
		}
		data, err := os.ReadFile(filepath.Join(dir, outName))
		if err != nil || len(data) == 0 {
			return
		}
		ok, err := cs.Add(data, ManifestEntry{
			ExpectedKind:   "native",
			ExpectedFormat: fmtID,
			Source:         "gen-win32",
			Variant:        variant,
			PayloadProfile: profile,
			MatchMode:      matchMode,
			ExpectedFiles:  prof.ExpectedMap(),
		})
		if err == nil && ok {
			added++
		}
	}

	// 1. CAZIPXP (caz)
	if exe, ok := exes["caz"]; ok {
		for _, pn := range singleNames {
			f := profiles[pn].Files[0].RelPath
			packAndAdd("caz", "cazipxp-default", pn, "basename", "out.caz", func(dir string) error {
				return runWin32Cmd(dir, 15*time.Second, exe, "-a", f, "out.caz")
			})
		}
		packAndAdd("caz", "cazipxp-nested", "multi_nested", "exact", "out.caz", func(dir string) error {
			return runWin32Cmd(dir, 15*time.Second, exe, "-a", "-r", "*", "out.caz")
		})
	}

	// 2. IMP (imp112: -0 Store, -1 LZ77, -2 BWT, -1 -mm Multimedia)
	if exe, ok := exes["imp"]; ok {
		fmt.Println("  [win32] packing imp...")
		for _, pn := range multiNames {
			files := fileList(profiles[pn])
			matchMode := "basename"
			if pn == "multi_nested" {
				matchMode = "exact"
			}
			for _, m := range []struct {
				tag   string
				flags []string
			}{
				{"store", []string{"-0", "-g"}},
				{"lz77", []string{"-1", "-g"}},
				{"bwt", []string{"-2", "-g"}},
				{"mm", []string{"-1", "-mm", "-g"}},
			} {
				packAndAdd("imp", "imp-"+m.tag, pn, matchMode, "out.imp", func(dir string) error {
					args := append([]string{"a"}, m.flags...)
					if pn == "multi_nested" {
						args = append(args, "-r", "-pl", "out.imp", "*.*")
					} else {
						args = append(args, "out.imp")
						args = append(args, files...)
					}
					return runWin32Cmd(dir, 8*time.Second, exe, args...)
				})
			}
		}
	}

	// 3. ChiefLZ (lza multi-file & lzz single-file)
	if exe, ok := exes["lza"]; ok {
		fmt.Println("  [win32] packing lza/lzz...")
		for _, pn := range multiNames {
			files := fileList(profiles[pn])
			matchMode := "basename"
			if pn == "multi_nested" {
				matchMode = "exact"
			}
			packAndAdd("lza", "chieflz-v2", pn, matchMode, "out.lza", func(dir string) error {
				if pn == "multi_nested" {
					return runWin32Cmd(dir, 6*time.Second, exe, "out.lza", "*.*", "/A", "/R")
				}
				args := []string{"out.lza"}
				args = append(args, files...)
				args = append(args, "/A")
				return runWin32Cmd(dir, 6*time.Second, exe, args...)
			})
		}
		for _, pn := range singleNames {
			if pn == "tiny" {
				// LZA32.EXE v1.01 has a known upstream encoder bug dropping the final byte on <=67B inputs.
				continue
			}
			f := profiles[pn].Files[0].RelPath
			packAndAdd("lzz", "chieflz-single", pn, "single_content", "out.lzz", func(dir string) error {
				return runWin32Cmd(dir, 6*time.Second, exe, f, "out.lzz")
			})
		}
	}

	// 4. SQX (sc16: Store, Fast, Normal, Solid, Recursive)
	if exe, ok := exes["sqx"]; ok {
		fmt.Println("  [win32] packing sqx...")
		for _, pn := range multiNames {
			matchMode := "basename"
			if pn == "multi_nested" {
				matchMode = "exact"
			}
			for _, m := range []struct {
				tag  string
				args []string
			}{
				{"store", []string{"a", "-m0", "-r"}},
				{"fast", []string{"a", "-m1", "-r"}},
				{"normal", []string{"a", "-m2", "-r"}},
				{"solid", []string{"a", "-m2", "-s", "-r"}},
			} {
				packAndAdd("sqx", "sqc-"+m.tag, pn, matchMode, "out.sqx", func(dir string) error {
					target := "*.*"
					if pn == "multi_nested" {
						target = "*"
					}
					args := append(append([]string(nil), m.args...), "-bp", dir, "out.sqx", target)
					return runWin32Cmd(dir, 8*time.Second, exe, args...)
				})
			}
		}
	}

	// 5. UHARC (uha: -m0 Store, -m1 ALZ1, -m2 ALZ2, -m3 ALZ3, -mz LZ78)
	if exe, ok := exes["uha"]; ok {
		fmt.Println("  [win32] packing uha...")
		for _, pn := range multiNames {
			matchMode := "basename"
			if pn == "multi_nested" {
				matchMode = "exact"
			}
			for _, m := range []struct {
				tag  string
				flag string
			}{
				{"store", "-m0"},
				{"alz1", "-m1"},
				{"alz2", "-m2"},
				{"alz3", "-m3"},
				{"lz78", "-mz"},
			} {
				packAndAdd("uha", "uharc-"+m.tag, pn, matchMode, "out.uha", func(dir string) error {
					args := []string{"a", m.flag, "-y+"}
					if pn == "multi_nested" {
						args = append(args, "-r+", "out.uha", "*")
					} else {
						args = append(args, "out.uha", "*.*")
					}
					return runWin32Cmd(dir, 8*time.Second, exe, args...)
				})
			}
		}
	}

	if err := cs.Save(); err != nil {
		return err
	}
	fmt.Printf("gen-win32 complete: +%d ground-truth Win32 archives (total corpus: %d)\n", added, len(cs.Entries()))
	return nil
}

func fileList(p PayloadProfile) []string {
	out := make([]string, len(p.Files))
	for i, f := range p.Files {
		out[i] = filepath.FromSlash(f.RelPath)
	}
	return out
}
