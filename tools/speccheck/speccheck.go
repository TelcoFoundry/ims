// Copyright (c) 2026 MakeMyTechnology. All rights reserved.
//
// Package speccheck — the spec-citation gate.
//
// Ported (in spirit and contract) from the mmt-studio-core tool of
// the same name: every "TS NN.NNN §x.y" / "RFC NNNN §x.y" citation in
// a Go comment is checked against the specs/ tree so a citation can
// never silently rot.
//
// Verdicts per citation:
//
//	OK        the document is on disk; for RFC .txt files the cited
//	          section number was also found in the text
//	MISSING   the document is on disk but the cited section is not
//	          in it → BUILD FAILURE (a wrong clause number is a bug
//	          in the comment, and comments are part of the product)
//	UNLOADED  the document is not in specs/ → reported, non-fatal
//	          unless SPECCHECK_STRICT=1 (the deliberate-deferral
//	          list lives in SPECS.md)
//
// Difference from the reference implementation, recorded honestly:
// the reference greps clause numbers inside 3GPP PDFs; this port
// verifies PDF PRESENCE only (LOADED/UNLOADED) because the IMS core
// carries no PDF text extractor. RFC .txt citations get full
// section-level verification.
package speccheck

import (
	"bufio"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
)

// Citation is one spec reference found in source.
type Citation struct {
	File string
	Line int
	Doc  string // "TS 24.229" or "RFC 3261"
	Sect string // "5.4.1.2" ("" = document-level citation)
}

var (
	tsRe  = regexp.MustCompile(`TS\s+(\d{2}\.\d{3})(?:\s*§\s*([0-9][0-9a-zA-Z.]*))?`)
	rfcRe = regexp.MustCompile(`RFC\s+(\d{3,5})(?:\s*§\s*([0-9][0-9a-zA-Z.]*))?`)
)

// Scan walks root for .go files and collects citations from comments.
func Scan(root string) ([]Citation, error) {
	var out []Citation
	err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			name := d.Name()
			if name == "specs" || name == ".git" || name == "vendor" {
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(path, ".go") {
			return nil
		}
		f, err := os.Open(path)
		if err != nil {
			return err
		}
		defer f.Close()
		sc := bufio.NewScanner(f)
		sc.Buffer(make([]byte, 1024*1024), 1024*1024)
		lineNo := 0
		for sc.Scan() {
			lineNo++
			line := sc.Text()
			// Comments only: citations in string literals are data.
			idx := strings.Index(line, "//")
			if idx < 0 {
				continue
			}
			comment := line[idx:]
			for _, m := range tsRe.FindAllStringSubmatch(comment, -1) {
				out = append(out, Citation{File: path, Line: lineNo, Doc: "TS " + m[1], Sect: m[2]})
			}
			for _, m := range rfcRe.FindAllStringSubmatch(comment, -1) {
				out = append(out, Citation{File: path, Line: lineNo, Doc: "RFC " + m[1], Sect: m[2]})
			}
		}
		return sc.Err()
	})
	return out, err
}

// Corpus indexes the specs/ tree.
type Corpus struct {
	// ts maps "24.229" → pdf path; rfc maps "3261" → txt path.
	ts  map[string]string
	rfc map[string]string
}

// LoadCorpus indexes specDir (specs/3gpp/** + specs/ietf/*).
func LoadCorpus(specDir string) (*Corpus, error) {
	c := &Corpus{ts: map[string]string{}, rfc: map[string]string{}}
	tsFile := regexp.MustCompile(`^ts_1(\d{2})(\d{3})v.*\.pdf$`)
	rfcFile := regexp.MustCompile(`^rfc(\d{3,5})\.txt$`)
	err := filepath.WalkDir(specDir, func(path string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		if m := tsFile.FindStringSubmatch(d.Name()); m != nil {
			c.ts[m[1]+"."+m[2]] = path
		}
		if m := rfcFile.FindStringSubmatch(d.Name()); m != nil {
			c.rfc[m[1]] = path
		}
		return nil
	})
	return c, err
}

// Result is the check outcome for one citation.
type Result struct {
	Citation
	Verdict string // OK | MISSING | UNLOADED
}

// Check verifies all citations against the corpus.
func (c *Corpus) Check(cits []Citation) []Result {
	// Cache RFC section scans: one file read per (rfc, sect-prefix).
	rfcSections := map[string]map[string]bool{}
	var out []Result
	for _, cit := range cits {
		r := Result{Citation: cit}
		switch {
		case strings.HasPrefix(cit.Doc, "TS "):
			num := strings.TrimPrefix(cit.Doc, "TS ")
			if _, ok := c.ts[num]; ok {
				r.Verdict = "OK" // presence-level check (see package doc)
			} else {
				r.Verdict = "UNLOADED"
			}
		case strings.HasPrefix(cit.Doc, "RFC "):
			num := strings.TrimPrefix(cit.Doc, "RFC ")
			path, ok := c.rfc[num]
			if !ok {
				r.Verdict = "UNLOADED"
				break
			}
			if cit.Sect == "" {
				r.Verdict = "OK"
				break
			}
			secs, cached := rfcSections[num]
			if !cached {
				secs = scanRFCSections(path)
				rfcSections[num] = secs
			}
			if secs[normalizeSect(cit.Sect)] {
				r.Verdict = "OK"
			} else {
				r.Verdict = "MISSING"
			}
		}
		out = append(out, r)
	}
	return out
}

// normalizeSect trims a trailing dot ("17.1.1." → "17.1.1").
func normalizeSect(s string) string { return strings.TrimSuffix(s, ".") }

// scanRFCSections extracts section numbers that appear at the start
// of a line ("17.1.1 INVITE Client Transaction") or as "Section X.Y"
// anywhere — the two shapes RFC texts use.
func scanRFCSections(path string) map[string]bool {
	out := map[string]bool{}
	f, err := os.Open(path)
	if err != nil {
		return out
	}
	defer f.Close()
	headRe := regexp.MustCompile(`^\s{0,3}([0-9]+(?:\.[0-9]+)*)\.?\s`)
	inlineRe := regexp.MustCompile(`Section\s+([0-9]+(?:\.[0-9]+)*)`)
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 1024*1024), 1024*1024)
	for sc.Scan() {
		line := sc.Text()
		if m := headRe.FindStringSubmatch(line); m != nil {
			out[m[1]] = true
		}
		for _, m := range inlineRe.FindAllStringSubmatch(line, -1) {
			out[m[1]] = true
		}
	}
	return out
}

// Report prints results and returns the exit verdict.
// strict escalates UNLOADED to fatal.
func Report(results []Result, strict bool) (fatal bool) {
	counts := map[string]int{}
	seenUnloaded := map[string]bool{}
	for _, r := range results {
		counts[r.Verdict]++
		switch r.Verdict {
		case "MISSING":
			fmt.Printf("MISSING  %s §%s cited at %s:%d — section not found in local text\n",
				r.Doc, r.Sect, r.File, r.Line)
			fatal = true
		case "UNLOADED":
			if !seenUnloaded[r.Doc] {
				seenUnloaded[r.Doc] = true
			}
			if strict {
				fatal = true
			}
		}
	}
	if len(seenUnloaded) > 0 {
		docs := make([]string, 0, len(seenUnloaded))
		for d := range seenUnloaded {
			docs = append(docs, d)
		}
		sort.Strings(docs)
		fmt.Printf("UNLOADED documents (cited, not in specs/ — see SPECS.md): %s\n",
			strings.Join(docs, ", "))
	}
	fmt.Printf("speccheck: %d citations — %d OK, %d MISSING, %d UNLOADED\n",
		len(results), counts["OK"], counts["MISSING"], counts["UNLOADED"])
	return fatal
}
