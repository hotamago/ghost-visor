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
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"testing"
)

func TestLoadRuntimeNamesFileValid(t *testing.T) {
	defer resetRuntimeNames()
	dir := t.TempDir()
	path := filepath.Join(dir, "runtime-names.json")
	content := `{
		"sidecar_dir": "custom-bin",
		"sentry": "kern-worker",
		"plugin_stack": "kern-worker-plug",
		"netgofer": "net-worker",
		"gofer": "fs-worker",
		"sandbox": "box-worker",
		"fd_parking": "fd-park",
		"proc_umounter": "umount-helper",
		"prewarmer": "prewarm-helper",
		"metric_server": "metrics-helper",
		"checkpoint_gofer": "ckpt-worker",
		"cid_format": "box-%06d",
		"do_prefix": "box-do",
		"sock_format": "box-%s"
	}`
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := loadRuntimeNamesFile(path); err != nil {
		t.Fatalf("loadRuntimeNamesFile failed: %v", err)
	}
	if binDirName != "custom-bin" {
		t.Errorf("binDirName = %q, want custom-bin", binDirName)
	}
	if GvisorSentry.Name != "kern-worker" {
		t.Errorf("GvisorSentry.Name = %q, want kern-worker", GvisorSentry.Name)
	}
	if Netgofer.Name != "net-worker" {
		t.Errorf("Netgofer.Name = %q, want net-worker", Netgofer.Name)
	}
	if SandboxArgv0() != "box-worker" {
		t.Errorf("SandboxArgv0() = %q, want box-worker", SandboxArgv0())
	}
	if GoferArgv0() != "fs-worker" {
		t.Errorf("GoferArgv0() = %q, want fs-worker", GoferArgv0())
	}
	if CheckpointGoferArgv0() != "ckpt-worker" {
		t.Errorf("CheckpointGoferArgv0() = %q, want ckpt-worker", CheckpointGoferArgv0())
	}
	if got := fmt.Sprintf(CIDFormat(), 42); got != "box-000042" {
		t.Errorf("CIDFormat sample = %q, want box-000042", got)
	}
	if DoPrefix() != "box-do" {
		t.Errorf("DoPrefix() = %q, want box-do", DoPrefix())
	}
	if got := fmt.Sprintf(SockFormat(), "abc"); got != "box-abc" {
		t.Errorf("SockFormat sample = %q, want box-abc", got)
	}
}

func TestLoadRuntimeNamesFileSecurityChecks(t *testing.T) {
	defer resetRuntimeNames()
	dir := t.TempDir()

	// Reject world-writable files.
	writable := filepath.Join(dir, "writable.json")
	if err := os.WriteFile(writable, []byte(`{"sentry":"evil"}`), 0o666); err != nil {
		t.Fatal(err)
	}
	// Chmod explicitly to defeat umask.
	if err := os.Chmod(writable, 0o666); err != nil {
		t.Fatal(err)
	}
	if err := loadRuntimeNamesFile(writable); err == nil {
		t.Fatal("expected error for world-writable runtime names file")
	}

	// Reject symlinks.
	target := filepath.Join(dir, "target.json")
	if err := os.WriteFile(target, []byte(`{"sentry":"ok"}`), 0o644); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(dir, "link.json")
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}
	if err := loadRuntimeNamesFile(link); err == nil {
		t.Fatal("expected error for symlink runtime names file")
	}
}

func TestApplyRuntimeNamesValidation(t *testing.T) {
	defer resetRuntimeNames()
	bad := []RuntimeNames{
		{SidecarDir: "../escape"},
		{Sentry: "a/b"},
		{DoPrefix: "bad name"},
		{CIDFormat: "very-long-prefix-%06d"},
		{CIDFormat: "no-verb"},
		{CIDFormat: "two-%d-%d"},
		{SockFormat: "no-verb"},
		{SockFormat: "bad/%s"},
		{SockFormat: "two-%s-%s"},
	}
	for _, tc := range bad {
		if err := applyRuntimeNames(&tc); err == nil {
			t.Errorf("expected validation error for %+v", tc)
		}
	}
}

func TestWithRuntimeNamesEnv(t *testing.T) {
	t.Setenv(runtimeNamesEnv, "/etc/ghost-run/runtime-names.json")
	got := WithRuntimeNamesEnv([]string{"FOO=bar", runtimeNamesEnv + "=/old"})
	want := []string{"FOO=bar", runtimeNamesEnv + "=/etc/ghost-run/runtime-names.json"}
	if !slices.Equal(got, want) {
		t.Fatalf("WithRuntimeNamesEnv = %v, want %v", got, want)
	}

	t.Setenv(runtimeNamesEnv, "")
	orig := []string{"FOO=bar"}
	if got := WithRuntimeNamesEnv(orig); !slices.Equal(got, orig) {
		t.Fatalf("WithRuntimeNamesEnv with empty env = %v, want %v", got, orig)
	}
}
