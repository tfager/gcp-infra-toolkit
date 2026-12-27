// Package run executes the external tools the delivery commands drive. Tests
// substitute a fake Runner.
package run

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"os"
	"os/exec"
	"strings"
)

// Command is one invocation of an external tool.
type Command struct {
	Name string
	Args []string
	// Dir is the working directory; empty means the current one.
	Dir string
	// Env is the complete environment; nil means the current one.
	Env    []string
	Stdout io.Writer
	Stderr io.Writer
}

// Runner runs commands.
type Runner interface {
	Run(ctx context.Context, command Command) error
}

// Exec runs commands as subprocesses.
type Exec struct{}

// Run implements Runner.
func (Exec) Run(ctx context.Context, command Command) error {
	cmd := exec.CommandContext(ctx, command.Name, command.Args...)
	cmd.Dir, cmd.Env = command.Dir, command.Env
	cmd.Stdin = os.Stdin
	cmd.Stdout, cmd.Stderr = command.Stdout, command.Stderr
	return cmd.Run()
}

// Output runs command and returns its standard output. The command's error
// output goes to stderr.
func Output(ctx context.Context, runner Runner, stderr io.Writer, command Command) ([]byte, error) {
	var stdout bytes.Buffer
	command.Stdout, command.Stderr = &stdout, stderr
	if err := runner.Run(ctx, command); err != nil {
		return nil, fmt.Errorf("%s %s: %w", command.Name, strings.Join(command.Args, " "), err)
	}
	return stdout.Bytes(), nil
}
