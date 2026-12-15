package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"testing"
)

// The env file keeps a value that the workload set before it sources
// the file, fills in unset or empty ones, and always sets CA paths.
func TestRenderBridgeEnvKeepsWorkloadValues(t *testing.T) {
	sh, err := exec.LookPath("sh")
	if err != nil {
		t.Skip("no sh")
	}
	path := filepath.Join(t.TempDir(), "env")
	vars := []pushdownEnvVar{
		{Name: "GH_TOKEN", Value: "ghp_clawpatrol_placeholder_do_not_use"},
		{Name: "GITHUB_TOKEN", Value: "ghp_clawpatrol_placeholder_do_not_use"},
		{Name: "EMPTY", Value: "pushed"},
		{Name: "QUOTED", Value: "it's $HOME"},
		{Name: "SSL_CERT_FILE", Value: "/clawpatrol/ca.crt"},
		{Name: "bad-name", Value: "x"},
	}
	if err := os.WriteFile(path, renderBridgeEnv(vars), 0o644); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(sh, "-c", `. "$1" && printf '%s|%s|%s|%s|%s' "$GH_TOKEN" "$GITHUB_TOKEN" "$EMPTY" "$QUOTED" "$SSL_CERT_FILE"`, "sh", path)
	cmd.Env = []string{"PATH=" + os.Getenv("PATH"), "GH_TOKEN=ghs_workload_own", "EMPTY=", "SSL_CERT_FILE=/etc/other.pem"}
	out, err := cmd.Output()
	if err != nil {
		t.Fatalf("source env: %v", err)
	}
	want := "ghs_workload_own|ghp_clawpatrol_placeholder_do_not_use|pushed|it's $HOME|/clawpatrol/ca.crt"
	if string(out) != want {
		t.Fatalf("got %q, want %q", out, want)
	}
}
