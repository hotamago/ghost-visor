// Copyright 2026 The gVisor Authors.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package gvisorbinaries

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
	"regexp"
	"strings"
	"syscall"

	"gvisor.dev/gvisor/pkg/log"
)

// runtimeNamesEnv points to an optional root-owned JSON file that overrides
// sidecar binary names, argv[0] labels, CID format, temp prefix, and control
// socket format at startup without binary patching.
const runtimeNamesEnv = "RUNTIME_NAMES_FILE"

const (
	defaultBinDirName          = "gvisor-bin"
	defaultSandboxArgv0        = "runsc-sandbox"
	defaultGoferArgv0          = "runsc-gofer"
	defaultCheckpointGoferArg0 = "runsc-checkpointgofer"
	defaultCIDFormat           = "runsc-%06d"
	defaultDoPrefix            = "runsc-do"
	defaultSockFormat          = "runsc-%s"
)

var (
	sandboxArgv0         = defaultSandboxArgv0
	goferArgv0           = defaultGoferArgv0
	checkpointGoferArgv0 = defaultCheckpointGoferArg0
	cidFormat            = defaultCIDFormat
	doPrefix             = defaultDoPrefix
	sockFormat           = defaultSockFormat
)

var cidFormatRe = regexp.MustCompile(`^[^/%[:space:]]*%0?[0-9]*d[^/%[:space:]]*$`)

// RuntimeNames holds optional overrides loaded from RUNTIME_NAMES_FILE.
type RuntimeNames struct {
	SidecarDir      string `json:"sidecar_dir"`
	Sentry          string `json:"sentry"`
	PluginStack     string `json:"plugin_stack"`
	Netgofer        string `json:"netgofer"`
	Gofer           string `json:"gofer"`
	Sandbox         string `json:"sandbox"`
	FDParking       string `json:"fd_parking"`
	ProcUmounter    string `json:"proc_umounter"`
	Prewarmer       string `json:"prewarmer"`
	MetricServer    string `json:"metric_server"`
	CheckpointGofer string `json:"checkpoint_gofer"`
	CIDFormat       string `json:"cid_format"`
	DoPrefix        string `json:"do_prefix"`
	SockFormat      string `json:"sock_format"`
}

func init() {
	loadRuntimeNamesFromEnv()
}

// SandboxArgv0 returns the configured argv[0] for the sandbox process.
func SandboxArgv0() string { return sandboxArgv0 }

// GoferArgv0 returns the configured argv[0] for the gofer process.
func GoferArgv0() string { return goferArgv0 }

// CheckpointGoferArgv0 returns the configured argv[0] for the checkpoint gofer process.
func CheckpointGoferArgv0() string { return checkpointGoferArgv0 }

// CIDFormat returns the configured container ID format string (for fmt.Sprintf with one int).
func CIDFormat() string { return cidFormat }

// DoPrefix returns the configured prefix for temporary directories created by do/sandboxexec.
func DoPrefix() string { return doPrefix }

// SockFormat returns the configured control socket/comment format string (for fmt.Sprintf with one string).
func SockFormat() string { return sockFormat }

// WithRuntimeNamesEnv preserves RUNTIME_NAMES_FILE in envv when set in the
// current process environment.
func WithRuntimeNamesEnv(envv []string) []string {
	val := os.Getenv(runtimeNamesEnv)
	if val == "" {
		return envv
	}
	out := make([]string, 0, len(envv)+1)
	for _, kv := range envv {
		if !strings.HasPrefix(kv, runtimeNamesEnv+"=") {
			out = append(out, kv)
		}
	}
	return append(out, runtimeNamesEnv+"="+val)
}

func isValidSimpleName(s string) bool {
	if s == "" || s == "." || strings.Contains(s, "..") {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c == '/' || c == '\x00' || c <= ' ' || c == 0x7f {
			return false
		}
	}
	return true
}

func isValidCIDFormat(f string) bool {
	if strings.ContainsRune(f, '\x00') || !cidFormatRe.MatchString(f) {
		return false
	}
	// ve- / vp- prefix (3 bytes) + formatted CID must fit in Linux IFNAMSIZ (15 bytes).
	sample := fmt.Sprintf(f, 999999)
	return len(sample) > 0 && len(sample) <= 12
}

func isValidSockFormat(f string) bool {
	if f == "" || strings.Contains(f, "/") || strings.ContainsAny(f, "\x00 \t\r\n") {
		return false
	}
	return strings.Count(f, "%s") == 1 && strings.Count(f, "%") == 1
}

func loadRuntimeNamesFromEnv() {
	path := os.Getenv(runtimeNamesEnv)
	if path == "" {
		return
	}
	if err := loadRuntimeNamesFile(path); err != nil {
		log.Warningf("Ignoring %s=%q: %v", runtimeNamesEnv, path, err)
	}
}

func loadRuntimeNamesFile(path string) error {
	// Check the opened file rather than the path, so that the file cannot be
	// swapped between the checks and the read. O_NONBLOCK keeps a FIFO from
	// blocking the open.
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return err
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		return err
	}
	if !fi.Mode().IsRegular() {
		return fmt.Errorf("not a regular file")
	}
	if fi.Mode().Perm()&0o022 != 0 {
		return fmt.Errorf("file must not be group- or world-writable (mode %o)", fi.Mode().Perm())
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok {
		return fmt.Errorf("cannot inspect file ownership")
	}
	euid := uint32(os.Geteuid())
	if st.Uid != 0 && st.Uid != euid {
		return fmt.Errorf("file owned by uid %d, want 0 or %d", st.Uid, euid)
	}
	data, err := io.ReadAll(f)
	if err != nil {
		return err
	}
	var names RuntimeNames
	if err := json.Unmarshal(data, &names); err != nil {
		return fmt.Errorf("invalid JSON: %w", err)
	}
	return applyRuntimeNames(&names)
}

func applyRuntimeNames(n *RuntimeNames) error {
	simpleFields := []struct {
		key string
		val string
	}{
		{"sidecar_dir", n.SidecarDir},
		{"sentry", n.Sentry},
		{"plugin_stack", n.PluginStack},
		{"netgofer", n.Netgofer},
		{"gofer", n.Gofer},
		{"sandbox", n.Sandbox},
		{"fd_parking", n.FDParking},
		{"proc_umounter", n.ProcUmounter},
		{"prewarmer", n.Prewarmer},
		{"metric_server", n.MetricServer},
		{"checkpoint_gofer", n.CheckpointGofer},
		{"do_prefix", n.DoPrefix},
	}
	for _, f := range simpleFields {
		if f.val != "" && !isValidSimpleName(f.val) {
			return fmt.Errorf("invalid %s %q", f.key, f.val)
		}
	}
	if n.CIDFormat != "" && !isValidCIDFormat(n.CIDFormat) {
		return fmt.Errorf("invalid cid_format %q", n.CIDFormat)
	}
	if n.SockFormat != "" && !isValidSockFormat(n.SockFormat) {
		return fmt.Errorf("invalid sock_format %q", n.SockFormat)
	}

	if n.SidecarDir != "" {
		binDirName = n.SidecarDir
	}
	if n.Sentry != "" {
		GvisorSentry.Name = n.Sentry
	}
	if n.PluginStack != "" {
		GvisorSentryPluginStack.Name = n.PluginStack
	}
	if n.Netgofer != "" {
		Netgofer.Name = n.Netgofer
	}
	if n.FDParking != "" {
		FDParking.Name = n.FDParking
	}
	if n.ProcUmounter != "" {
		ProcUmounter.Name = n.ProcUmounter
	}
	if n.Prewarmer != "" {
		GvisorSentryPrewarmer.Name = n.Prewarmer
	}
	if n.MetricServer != "" {
		MetricServer.Name = n.MetricServer
	}
	if n.CheckpointGofer != "" {
		CheckpointGofer.Name = n.CheckpointGofer
		checkpointGoferArgv0 = n.CheckpointGofer
	}
	if n.Gofer != "" {
		goferArgv0 = n.Gofer
	}
	if n.Sandbox != "" {
		sandboxArgv0 = n.Sandbox
	}
	if n.CIDFormat != "" {
		cidFormat = n.CIDFormat
	}
	if n.DoPrefix != "" {
		doPrefix = n.DoPrefix
	}
	if n.SockFormat != "" {
		sockFormat = n.SockFormat
	}
	return nil
}

func resetRuntimeNames() {
	binDirName = defaultBinDirName
	MetricServer.Name = metricServerName
	CheckpointGofer.Name = checkpointGoferName
	Netgofer.Name = netgoferName
	GvisorSentry.Name = gvisorSentryName
	GvisorSentryPluginStack.Name = gvisorSentryPluginStackName
	GvisorSentryPrewarmer.Name = prewarmerName
	FDParking.Name = fdParkingName
	ProcUmounter.Name = procUmounterName
	sandboxArgv0 = defaultSandboxArgv0
	goferArgv0 = defaultGoferArgv0
	checkpointGoferArgv0 = defaultCheckpointGoferArg0
	cidFormat = defaultCIDFormat
	doPrefix = defaultDoPrefix
	sockFormat = defaultSockFormat
}
