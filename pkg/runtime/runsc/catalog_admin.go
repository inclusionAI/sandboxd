// Copyright (c) 2026 Ant Group Corporation.
// SPDX-License-Identifier: Apache-2.0

package runsc

import (
	"errors"
	"flag"
	"fmt"
	"os"
	"path/filepath"

	"golang.org/x/sys/unix"
)

// ManageCheckpointStore runs outside the daemon. Public checkpoint removal
// remains owned by the coordinator. Only unreferenced private names are swept.
func ManageCheckpointStore(args []string) error {
	fs := flag.NewFlagSet("checkpoint-store", flag.ContinueOnError)
	rw := fs.String("rw-root", "", "checkpoint publication root")
	control := fs.String("reference-root", "", "control directory shared by all nodes")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() != 1 || (fs.Arg(0) != "init" && fs.Arg(0) != "gc") {
		return errors.New("expected checkpoint-store --rw-root PATH --reference-root PATH init|gc")
	}
	if *rw == "/" || !filepath.IsAbs(*rw) || filepath.Clean(*rw) != *rw {
		return errors.New("absolute, non-root publication directory required")
	}
	r := checkpointRoots{rw: *rw}
	fd, err := openCheckpointDir(r.rw, &r.rwDev)
	if err != nil {
		return err
	}
	unix.Close(fd)
	c, err := openCatalog(r, *control)
	if err != nil {
		return err
	}
	if fs.Arg(0) == "init" {
		return c.initialize()
	}
	n, err := c.collect()
	fmt.Fprintf(os.Stdout, "collected %d unreferenced generations\n", n)
	return err
}
