package distro

import (
	"slices"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

// Every mapped pair below was checked against OSV: the source exists in that
// release and its records enumerate that version.
func TestUbuntuKernelSource(t *testing.T) {
	const noble, jammy, focal = "Ubuntu:24.04:LTS", "Ubuntu:22.04:LTS", "Ubuntu:20.04:LTS"
	tests := []struct {
		name              string
		eco, bin, ver     string
		wantSrc, wantSrcV string
	}{
		{"aws metapackage, hyphenated version", noble, "linux-aws", "7.0.0-1021.22~24.04.1", "linux-aws-7.0", "7.0.0-1021.22~24.04.1"},
		{"aws metapackage, linux-meta dotted version", noble, "linux-aws", "7.0.0.1021.22~24.04.1", "linux-aws-7.0", "7.0.0-1021.22~24.04.1"},
		{"aws image", noble, "linux-image-7.0.0-1021-aws", "7.0.0-1021.22~24.04.1", "linux-aws-7.0", "7.0.0-1021.22~24.04.1"},
		{"aws unsigned image", noble, "linux-image-unsigned-7.0.0-1021-aws", "7.0.0-1021.22~24.04.1", "linux-aws-7.0", "7.0.0-1021.22~24.04.1"},
		{"aws modules", noble, "linux-modules-7.0.0-1021-aws", "7.0.0-1021.22~24.04.1", "linux-aws-7.0", "7.0.0-1021.22~24.04.1"},
		{"aws modules-extra", noble, "linux-modules-extra-7.0.0-1021-aws", "7.0.0-1021.22~24.04.1", "linux-aws-7.0", "7.0.0-1021.22~24.04.1"},
		{"aws headers", noble, "linux-headers-7.0.0-1021-aws", "7.0.0-1021.22~24.04.1", "linux-aws-7.0", "7.0.0-1021.22~24.04.1"},
		{"aws tools", noble, "linux-tools-7.0.0-1021-aws", "7.0.0-1021.22~24.04.1", "linux-aws-7.0", "7.0.0-1021.22~24.04.1"},
		{"aws cloud-tools", noble, "linux-cloud-tools-7.0.0-1021-aws", "7.0.0-1021.22~24.04.1", "linux-aws-7.0", "7.0.0-1021.22~24.04.1"},
		{"aws buildinfo", noble, "linux-buildinfo-7.0.0-1021-aws", "7.0.0-1021.22~24.04.1", "linux-aws-7.0", "7.0.0-1021.22~24.04.1"},
		{"aws image metapackage", noble, "linux-image-aws", "7.0.0.1021.22~24.04.1", "linux-aws-7.0", "7.0.0-1021.22~24.04.1"},
		{"aws headers metapackage", noble, "linux-headers-aws", "7.0.0.1021.22~24.04.1", "linux-aws-7.0", "7.0.0-1021.22~24.04.1"},
		{"aws on jammy", jammy, "linux-aws", "6.8.0-1076.82~22.04.1", "linux-aws-6.8", "6.8.0-1076.82~22.04.1"},
		{"azure", jammy, "linux-image-6.8.0-1077-azure", "6.8.0-1077.86~22.04.1", "linux-azure-6.8", "6.8.0-1077.86~22.04.1"},
		{"azure-fde", jammy, "linux-image-unsigned-6.8.0-1075-azure-fde", "6.8.0-1075.82~22.04.1", "linux-azure-fde-6.8", "6.8.0-1075.82~22.04.1"},
		{"gcp", jammy, "linux-gcp", "6.8.0-1077.85~22.04.1", "linux-gcp-6.8", "6.8.0-1077.85~22.04.1"},
		{"gcp 64k", jammy, "linux-image-6.8.0-1077-gcp-64k", "6.8.0-1077.85~22.04.1", "linux-gcp-6.8", "6.8.0-1077.85~22.04.1"},
		{"gke", focal, "linux-image-5.15.0-1039-gke", "5.15.0-1039.44~20.04.1", "linux-gke-5.15", "5.15.0-1039.44~20.04.1"},
		{"oracle", focal, "linux-oracle", "5.13.0-1036.43~20.04.1", "linux-oracle-5.13", "5.13.0-1036.43~20.04.1"},
		{"ibm", jammy, "linux-image-6.8.0-1076-ibm", "6.8.0-1076.77~22.04.1", "linux-ibm-6.8", "6.8.0-1076.77~22.04.1"},
		{"generic on jammy", jammy, "linux-image-6.8.0-163-generic", "6.8.0-163.163~22.04.1", "linux-hwe-6.8", "6.8.0-163.163~22.04.1"},
		{"lowlatency three-part upload", jammy, "linux-image-6.8.0-163-lowlatency", "6.8.0-163.163.1~22.04.1", "linux-lowlatency-hwe-6.8", "6.8.0-163.163.1~22.04.1"},
		{"lowlatency metapackage, dotted", jammy, "linux-lowlatency-hwe-22.04", "6.8.0.163.163.1~22.04.1", "linux-lowlatency-hwe-6.8", "6.8.0-163.163.1~22.04.1"},
		{"generic 64k", noble, "linux-image-6.17.0-14-generic-64k", "6.17.0-14.14~24.04.1", "linux-hwe-6.17", "6.17.0-14.14~24.04.1"},
		{"generic is linux-hwe", focal, "linux-image-5.13.0-52-generic", "5.13.0-52.59~20.04.1", "linux-hwe-5.13", "5.13.0-52.59~20.04.1"},
		{"generic hwe metapackage", focal, "linux-generic-hwe-20.04", "5.13.0.52.59~20.04.1", "linux-hwe-5.13", "5.13.0-52.59~20.04.1"},
		{"generic hwe image metapackage", focal, "linux-image-generic-hwe-20.04", "5.13.0.52.59~20.04.1", "linux-hwe-5.13", "5.13.0-52.59~20.04.1"},
		{"lowlatency is linux-lowlatency-hwe", focal, "linux-image-5.15.0-202-lowlatency", "5.15.0-202.212~20.04.1", "linux-lowlatency-hwe-5.15", "5.15.0-202.212~20.04.1"},
		{"a second backport rebuild keeps its tail", jammy, "linux-image-unsigned-6.2.0-1019-azure-fde", "6.2.0-1019.19~22.04.1.1", "linux-azure-fde-6.2", "6.2.0-1019.19~22.04.1.1"},
		// focal's lowlatency kernels before 5.15 come from linux-hwe-X.Y, not a
		// lowlatency line: no name rule, only the table, says so.
		{"focal lowlatency below 5.15 is linux-hwe", focal, "linux-image-5.13.0-52-lowlatency", "5.13.0-52.59~20.04.1", "linux-hwe-5.13", "5.13.0-52.59~20.04.1"},
		{"focal lowlatency metapackage below 5.15", focal, "linux-lowlatency-hwe-20.04", "5.11.0.46.51~20.04.1", "linux-hwe-5.11", "5.11.0-46.51~20.04.1"},
		{"bionic generic", "Ubuntu:18.04:LTS", "linux-image-5.4.0-150-generic", "5.4.0-150.167~18.04.1", "linux-hwe-5.4", "5.4.0-150.167~18.04.1"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			src, srcV, ok := UbuntuKernelSource(tc.eco, tc.bin, tc.ver)
			require.True(t, ok)
			require.Equal(t, tc.wantSrc, src)
			require.Equal(t, tc.wantSrcV, srcV)
		})
	}
}

// Anything not confidently a backported kernel stays unmapped: the caller keeps
// asking by the binary's own name and the node keeps its no-source-names gap.
func TestUbuntuKernelSource_Unmapped(t *testing.T) {
	const noble = "Ubuntu:24.04:LTS"
	tests := []struct {
		name          string
		eco, bin, ver string
	}{
		{"release kernel has no backport suffix", noble, "linux-aws", "6.8.0-1076.82"},
		{"suffix names another release", noble, "linux-aws", "6.8.0-1076.82~22.04.1"},
		{"debian is not ubuntu", "Debian:12", "linux-aws", "7.0.0-1021.22~24.04.1"},
		{"bare ubuntu has no release to check", "Ubuntu", "linux-aws", "7.0.0-1021.22~24.04.1"},
		{"unlisted flavour", noble, "linux-image-7.0.0-1021-raspi", "7.0.0-1021.22~24.04.1"},
		{"virtual metapackage is not a flavour we map", noble, "linux-virtual-hwe-24.04", "6.17.0.14.14~24.04.1"},
		{"a source-named binary is left alone", noble, "linux-aws-7.0-headers-7.0.0-1021", "7.0.0-1021.22~24.04.1"},
		{"firmware is not a kernel", noble, "linux-firmware", "20240318.git3b128b60-0ubuntu2~24.04.1"},
		{"libc headers are not a kernel", noble, "linux-libc-dev", "6.8.0-90.91"},
		{"not a linux package", noble, "openssl", "3.0.13-0ubuntu3.6~24.04.1"},
		{"tools-common is not a flavour", noble, "linux-tools-common", "7.0.0-1021.22~24.04.1"},
		{"malformed version", noble, "linux-aws", "7.0-1021~24.04"},
		{"version without upload", noble, "linux-aws", "7.0.0-1021~24.04.1"},
		{"empty", noble, "", ""},
		{"a line the release does not have", noble, "linux-aws", "6.9.0-1001.1~24.04.1"},
		{"a flavour the line does not build", noble, "linux-image-6.17.0-14-lowlatency", "6.17.0-14.14~24.04.1"},
		{"a release the table does not list", "Ubuntu:16.04:LTS", "linux-aws", "4.15.0-1001.1~16.04.1"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			_, _, ok := UbuntuKernelSource(tc.eco, tc.bin, tc.ver)
			require.False(t, ok)
		})
	}
}

// Every (release, line, flavour) the table lists maps to its own source,
// unless another source of that release and X.Y builds the same flavour.
func TestUbuntuKernelSource_EveryTableEntry(t *testing.T) {
	for release, sources := range ubuntuBackportedKernels {
		eco := "Ubuntu:" + release + ":LTS"
		for src, flavours := range sources {
			xy := src[strings.LastIndex(src, "-")+1:]
			for _, flavour := range flavours {
				builders := 0
				for other, fl := range sources {
					if strings.HasSuffix(other, "-"+xy) && slices.Contains(fl, flavour) {
						builders++
					}
				}
				version := xy + ".0-1001.1~" + release + ".1"
				got, _, ok := UbuntuKernelSource(eco, "linux-image-"+xy+".0-1001-"+flavour, version)
				if builders > 1 {
					require.False(t, ok, "%s %s %s is ambiguous", release, xy, flavour)
					continue
				}
				require.True(t, ok, "%s %s %s", release, src, flavour)
				require.Equal(t, src, got)
			}
		}
	}
}

// Two sources building one flavour for one X.Y is ambiguous, never a guess.
func TestUbuntuKernelSource_Ambiguous(t *testing.T) {
	saved := ubuntuBackportedKernels
	t.Cleanup(func() { ubuntuBackportedKernels = saved })
	ubuntuBackportedKernels = map[string]map[string][]string{
		"24.04": {"linux-hwe-7.0": {"generic"}, "linux-other-7.0": {"generic"}, "linux-aws-7.0": {"aws"}},
	}
	_, _, ok := UbuntuKernelSource("Ubuntu:24.04:LTS", "linux-image-7.0.0-1021-generic", "7.0.0-1021.22~24.04.1")
	require.False(t, ok)
	src, _, ok := UbuntuKernelSource("Ubuntu:24.04:LTS", "linux-aws", "7.0.0-1021.22~24.04.1")
	require.True(t, ok)
	require.Equal(t, "linux-aws-7.0", src)
}
