package main

import (
	"bytes"
	"fmt"
	"regexp"
)

var shellVarName = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*$`)

// renderBridgeEnv renders vars as shell lines for the workload to
// source. CA path vars always export, because the local bundle must
// win. Other vars export only when the workload has not set them, so a
// real token that the workload set itself stays. This is the same rule
// that applyEnvPushdownVars uses for `clawpatrol run`. Names that are
// not shell identifiers are skipped.
func renderBridgeEnv(vars []pushdownEnvVar) []byte {
	var buf bytes.Buffer
	for _, ev := range vars {
		if !shellVarName.MatchString(ev.Name) {
			continue
		}
		if clawpatrolCAVarNames[ev.Name] {
			fmt.Fprintf(&buf, "export %s=%s\n", ev.Name, shellSingleQuote(ev.Value))
			continue
		}
		fmt.Fprintf(&buf, "[ -n \"${%s:-}\" ] || export %s=%s\n", ev.Name, ev.Name, shellSingleQuote(ev.Value))
	}
	return buf.Bytes()
}
