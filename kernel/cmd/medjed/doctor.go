package main

import (
	"flag"
	"fmt"

	"medjed.dev/kernel/internal/doctor"
)

// cmdDoctor is the host session's warm-up: it reports whether the toolkit is
// functional and, with --warmup, runs one loopback action through the real
// gate, runner, evidence store and ledger.
func cmdDoctor(args []string) (int, error) {
	fs := flag.NewFlagSet("doctor", flag.ContinueOnError)
	home := fs.String("home", "", "toolkit root (default: discover)")
	roePath := fs.String("roe", "", "RoE profile to validate (default: <home>/roe/range.json)")
	instruments := fs.String("instruments", "", "instrument manifest directory (default: <home>/instruments)")
	corpusDir := fs.String("corpus", "", "derived corpus directory (default: <home>/corpus)")
	egressSocket := fs.String("egress-socket", "", "CAUSEWAY control socket to ping (optional)")
	warmup := fs.Bool("warmup", true, "run one loopback gate/runner/ledger action")
	asJSON := fs.Bool("json", false, "print the report as JSON")
	if err := fs.Parse(args); err != nil {
		return exitUsage, err
	}
	rep := doctor.Run(doctor.Options{
		Home:         *home,
		Roe:          *roePath,
		Instruments:  *instruments,
		Corpus:       *corpusDir,
		EgressSocket: *egressSocket,
		Warmup:       *warmup,
	})
	if *asJSON {
		if code, err := printJSON(rep); err != nil {
			return code, err
		}
	} else {
		fmt.Printf("medjed doctor %s\n", rep.Version)
		if rep.Home != "" {
			fmt.Printf("  home: %s\n", rep.Home)
		}
		for _, c := range rep.Checks {
			fmt.Printf("  %-4s %-18s %s\n", c.Status, c.Name, c.Detail)
		}
		present := 0
		for _, t := range rep.Tools {
			if t.Status == "ok" {
				present++
			}
		}
		fmt.Printf("  tools: %d/%d present\n", present, len(rep.Tools))
		fmt.Printf("  ready: %v (%d failures, %d warnings)\n", rep.Ready, rep.Failures, rep.Warnings)
	}
	if !rep.Ready {
		return exitError, fmt.Errorf("doctor: %d required check(s) failed", rep.Failures)
	}
	return exitOK, nil
}
