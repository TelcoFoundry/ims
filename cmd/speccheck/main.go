// Copyright (c) 2026 MakeMyTechnology. All rights reserved.
//
// speccheck binary — run from the repo root (or pass the root as
// argv[1]). Exit 1 on MISSING citations; SPECCHECK_STRICT=1 also
// fails on UNLOADED.
package main

import (
	"fmt"
	"os"
	"path/filepath"

	"github.com/TelcoFoundry/ims/tools/speccheck"
)

func main() {
	root := "."
	if len(os.Args) > 1 {
		root = os.Args[1]
	}
	cits, err := speccheck.Scan(root)
	if err != nil {
		fmt.Fprintln(os.Stderr, "speccheck: scan:", err)
		os.Exit(2)
	}
	corpus, err := speccheck.LoadCorpus(filepath.Join(root, "specs"))
	if err != nil {
		fmt.Fprintln(os.Stderr, "speccheck: corpus:", err)
		os.Exit(2)
	}
	strict := os.Getenv("SPECCHECK_STRICT") == "1"
	if speccheck.Report(corpus.Check(cits), strict) {
		os.Exit(1)
	}
}
