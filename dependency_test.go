package toolkit

import (
	"os/exec"
	"strings"
	"testing"
)

// Application binaries link this module, so it must never pull in Pulumi.
func TestNoPulumiDependency(t *testing.T) {
	t.Parallel()

	output, err := exec.Command("go", "list", "-deps", "-test", "./...").Output()
	if err != nil {
		t.Fatalf("go list: %v", err)
	}
	for _, dependency := range strings.Fields(string(output)) {
		if strings.HasPrefix(dependency, "github.com/pulumi/") {
			t.Errorf("module depends on %s", dependency)
		}
	}
}
