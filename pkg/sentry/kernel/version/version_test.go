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

package version

import (
	"strings"
	"testing"
)

func TestLinuxReleaseAndVersionOverrides(t *testing.T) {
	origRelease := release
	origVersion := LinuxVersion
	defer func() {
		release = origRelease
		LinuxVersion = origVersion
	}()

	release = defaultRelease
	LinuxVersion = defaultVersion

	if got := LinuxRelease(); got != defaultRelease {
		t.Fatalf("default LinuxRelease() = %q, want %q", got, defaultRelease)
	}
	if LinuxVersion != defaultVersion {
		t.Fatalf("default LinuxVersion = %q, want %q", LinuxVersion, defaultVersion)
	}

	UseRDMARelease()
	if got := LinuxRelease(); got != rdmaRelease {
		t.Fatalf("after UseRDMARelease(), LinuxRelease() = %q, want %q", got, rdmaRelease)
	}

	// Empty strings must be no-ops.
	SetLinuxRelease("")
	SetLinuxVersion("")
	if got := LinuxRelease(); got != rdmaRelease {
		t.Fatalf("empty SetLinuxRelease modified release to %q", got)
	}
	if LinuxVersion != defaultVersion {
		t.Fatalf("empty SetLinuxVersion modified LinuxVersion to %q", LinuxVersion)
	}

	// Normal overrides.
	SetLinuxRelease("6.8.0-45-generic")
	SetLinuxVersion("#45-Ubuntu SMP PREEMPT_DYNAMIC")
	if got := LinuxRelease(); got != "6.8.0-45-generic" {
		t.Fatalf("LinuxRelease() = %q, want %q", got, "6.8.0-45-generic")
	}
	if LinuxVersion != "#45-Ubuntu SMP PREEMPT_DYNAMIC" {
		t.Fatalf("LinuxVersion = %q, want %q", LinuxVersion, "#45-Ubuntu SMP PREEMPT_DYNAMIC")
	}

	// Values longer than 64 bytes must be truncated.
	longVal := strings.Repeat("a", 80)
	SetLinuxRelease(longVal)
	SetLinuxVersion(longVal)
	if len(LinuxRelease()) != maxUTSFieldLen {
		t.Fatalf("len(LinuxRelease()) = %d, want %d", len(LinuxRelease()), maxUTSFieldLen)
	}
	if len(LinuxVersion) != maxUTSFieldLen {
		t.Fatalf("len(LinuxVersion) = %d, want %d", len(LinuxVersion), maxUTSFieldLen)
	}
}
