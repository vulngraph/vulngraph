package distro

import (
	"regexp"
	"slices"
	"strings"
)

// Ubuntu backports a newer kernel to an LTS release as its own SOURCE package,
// named for the flavour and the kernel's major.minor: the 7.0 AWS kernel on
// 24.04 is source linux-aws-7.0, version "7.0.0-1021.22~24.04.1". The "~24.04"
// backport suffix is what says so. Its binaries (linux-image-7.0.0-1021-aws,
// the linux-aws metapackage, …) share names with the release's own kernel
// source (linux-aws, the 6.8 kernel), so a binary asked by its own name is
// held against the wrong kernel.
//
// ubuntuKernelVersion is a kernel package version with the backport suffix:
// "X.Y.Z-ABI.UPLOAD~RR.MM.N" for the kernel binaries, and the metapackage form
// "X.Y.Z.ABI.UPLOAD~RR.MM.N" that linux-meta-* publishes. Group 1 is X.Y, 2 the
// rest of the upstream version, 3 ABI.UPLOAD (lowlatency adds a third part,
// "163.163.1"), 4 the release, 5 the tail.
var ubuntuKernelVersion = regexp.MustCompile(`^([0-9]+\.[0-9]+)(\.[0-9]+)[-.]([0-9]+(?:\.[0-9]+)+)~([0-9]{2}\.[0-9]{2})((?:\.[0-9]+)+)$`)

// ubuntuKernelBinary matches the binaries a kernel source builds, capturing the
// flavour: metapackages (linux-aws, linux-image-aws, linux-headers-aws, …) and
// versioned binaries (linux-image-unsigned-7.0.0-1021-aws, …).
var ubuntuKernelBinary = regexp.MustCompile(`^linux-(?:(?:image(?:-unsigned)?|headers|modules(?:-extra)?|tools|cloud-tools|buildinfo)-)?(?:[0-9]+\.[0-9]+\.[0-9]+-[0-9]+-)?([a-z][a-z0-9.-]*?)(?:-64k)?$`)

// ubuntuBackportedKernels is, per LTS release, every backported kernel source
// Ubuntu's OSV records name (linux-<line>-<X.Y>, versions carrying that
// release's "~YY.MM" suffix) and the kernel flavours its linux-image binaries
// build, read from those records' affected[].ecosystem_specific.binaries.
// It is what makes a mapping confident: focal's 5.13 lowlatency kernel is
// built by linux-hwe-5.13, its 5.15 one by linux-lowlatency-hwe-5.15, and no
// name rule says so. A flavour two sources of one X.Y build is ambiguous and
// unmapped. The riscv ports (linux-riscv-X.Y) are left out: they build
// "generic" too, and the inventories that lack source names (SSM, OS Config)
// describe cloud VMs, which are never riscv. A source added after this table
// was read is unmapped, a lower bound, until it is added here.
var ubuntuBackportedKernels = map[string]map[string][]string{
	"18.04": {
		"linux-aws-5.0":    {"aws"},
		"linux-aws-5.3":    {"aws"},
		"linux-aws-5.4":    {"aws"},
		"linux-azure-5.3":  {"azure"},
		"linux-azure-5.4":  {"azure"},
		"linux-gcp-5.3":    {"gcp"},
		"linux-gcp-5.4":    {"gcp"},
		"linux-gke-5.0":    {"gke"},
		"linux-gke-5.3":    {"gke"},
		"linux-gke-5.4":    {"gke"},
		"linux-gkeop-5.4":  {"gkeop"},
		"linux-hwe-5.4":    {"generic", "lowlatency"},
		"linux-ibm-5.4":    {"ibm"},
		"linux-oracle-5.0": {"oracle"},
		"linux-oracle-5.3": {"oracle"},
		"linux-oracle-5.4": {"oracle"},
		"linux-raspi-5.4":  {"raspi"},
		"linux-raspi2-5.3": {"raspi2"},
	},
	"20.04": {
		"linux-aws-5.11":            {"aws"},
		"linux-aws-5.13":            {"aws"},
		"linux-aws-5.15":            {"aws"},
		"linux-aws-5.8":             {"aws"},
		"linux-azure-5.11":          {"azure"},
		"linux-azure-5.13":          {"azure"},
		"linux-azure-5.15":          {"azure"},
		"linux-azure-5.8":           {"azure"},
		"linux-azure-fde-5.15":      {"azure-fde"},
		"linux-gcp-5.11":            {"gcp"},
		"linux-gcp-5.13":            {"gcp"},
		"linux-gcp-5.15":            {"gcp"},
		"linux-gcp-5.8":             {"gcp"},
		"linux-gke-5.15":            {"gke"},
		"linux-gkeop-5.15":          {"gkeop"},
		"linux-hwe-5.11":            {"generic", "lowlatency"},
		"linux-hwe-5.13":            {"generic", "lowlatency"},
		"linux-hwe-5.15":            {"generic"},
		"linux-hwe-5.8":             {"generic", "lowlatency"},
		"linux-ibm-5.15":            {"ibm"},
		"linux-intel-iotg-5.15":     {"intel-iotg"},
		"linux-lowlatency-hwe-5.15": {"lowlatency"},
		"linux-nvidia-tegra-5.15":   {"nvidia-tegra", "nvidia-tegra-rt"},
		"linux-oracle-5.11":         {"oracle"},
		"linux-oracle-5.13":         {"oracle"},
		"linux-oracle-5.15":         {"oracle"},
		"linux-oracle-5.8":          {"oracle"},
	},
	"22.04": {
		"linux-allwinner-5.19":      {"allwinner"},
		"linux-aws-5.19":            {"aws"},
		"linux-aws-6.2":             {"aws"},
		"linux-aws-6.5":             {"aws"},
		"linux-aws-6.8":             {"aws"},
		"linux-azure-5.19":          {"azure"},
		"linux-azure-6.2":           {"azure"},
		"linux-azure-6.5":           {"azure"},
		"linux-azure-6.8":           {"azure"},
		"linux-azure-fde-5.19":      {"azure-fde"},
		"linux-azure-fde-6.2":       {"azure-fde"},
		"linux-azure-fde-6.8":       {"azure-fde"},
		"linux-gcp-5.19":            {"gcp"},
		"linux-gcp-6.2":             {"gcp"},
		"linux-gcp-6.5":             {"gcp"},
		"linux-gcp-6.8":             {"gcp"},
		"linux-hwe-5.19":            {"generic"},
		"linux-hwe-6.2":             {"generic"},
		"linux-hwe-6.5":             {"generic"},
		"linux-hwe-6.8":             {"generic"},
		"linux-ibm-6.8":             {"ibm"},
		"linux-lowlatency-hwe-5.19": {"lowlatency"},
		"linux-lowlatency-hwe-6.2":  {"lowlatency"},
		"linux-lowlatency-hwe-6.5":  {"lowlatency"},
		"linux-lowlatency-hwe-6.8":  {"lowlatency"},
		"linux-nvidia-6.2":          {"nvidia"},
		"linux-nvidia-6.8":          {"nvidia"},
		"linux-oracle-6.5":          {"oracle"},
		"linux-oracle-6.8":          {"oracle"},
		"linux-starfive-5.19":       {"starfive"},
		"linux-starfive-6.2":        {"starfive"},
		"linux-starfive-6.5":        {"starfive"},
	},
	"24.04": {
		"linux-aws-6.14":            {"aws"},
		"linux-aws-6.17":            {"aws"},
		"linux-aws-7.0":             {"aws"},
		"linux-azure-6.11":          {"azure"},
		"linux-azure-6.14":          {"azure"},
		"linux-azure-6.17":          {"azure"},
		"linux-azure-7.0":           {"azure"},
		"linux-azure-fde-6.14":      {"azure-fde"},
		"linux-azure-fde-6.17":      {"azure-fde"},
		"linux-azure-fde-7.0":       {"azure-fde"},
		"linux-gcp-6.11":            {"gcp"},
		"linux-gcp-6.14":            {"gcp"},
		"linux-gcp-6.17":            {"gcp"},
		"linux-gcp-7.0":             {"gcp"},
		"linux-hwe-6.11":            {"generic"},
		"linux-hwe-6.14":            {"generic"},
		"linux-hwe-6.17":            {"generic"},
		"linux-hwe-7.0":             {"generic"},
		"linux-lowlatency-hwe-6.11": {"lowlatency"},
		"linux-nvidia-7.0":          {"nvidia"},
		"linux-oracle-6.14":         {"oracle"},
		"linux-oracle-6.17":         {"oracle"},
		"linux-oracle-7.0":          {"oracle"},
	},
}

// UbuntuKernelSource names the source package of an Ubuntu backported kernel
// binary whose source the inventory did not record (dpkg read through SSM or
// GCP OS Config), and the source version to ask at. ok is false when the
// binary is not one, or its source is not known for certain: no backport
// suffix, a suffix for another release, a release, line or flavour
// ubuntuBackportedKernels does not list, or two sources building it. The caller then keeps asking by the binary's own name, a
// lower bound.
func UbuntuKernelSource(ecosystem, name, version string) (source, sourceVersion string, ok bool) {
	if fam, _ := FamilyOf(ecosystem); fam.Name != "Ubuntu" {
		return "", "", false
	}
	v := ubuntuKernelVersion.FindStringSubmatch(version)
	if v == nil || v[4] != Release(ecosystem) {
		return "", "", false
	}
	b := ubuntuKernelBinary.FindStringSubmatch(name)
	if b == nil {
		return "", "", false
	}
	flavour := b[1]
	if hwe, ok := strings.CutSuffix(flavour, "-hwe-"+v[4]); ok {
		flavour = hwe // linux-generic-hwe-24.04, linux-image-generic-hwe-24.04
	}
	for src, flavours := range ubuntuBackportedKernels[v[4]] {
		if !strings.HasSuffix(src, "-"+v[1]) || !slices.Contains(flavours, flavour) {
			continue
		}
		if source != "" {
			return "", "", false // two sources build this flavour: ambiguous
		}
		source = src
	}
	if source == "" {
		return "", "", false
	}
	return source, v[1] + v[2] + "-" + v[3] + "~" + v[4] + v[5], true
}
