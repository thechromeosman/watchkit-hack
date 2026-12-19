//go:build !windows

package guard

import "os/exec"

func silent(cmd *exec.Cmd) {}
