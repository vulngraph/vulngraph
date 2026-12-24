package distro

import (
	"regexp"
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

// ubuntuKernelSources maps a kernel flavour to the source-name prefix of its
// backported kernels, as Ubuntu's OSV records name them (linux-aws-6.8,
// linux-hwe-5.15, linux-lowlatency-hwe-5.15, linux-azure-fde-6.8, …). Only
// flavours whose backports follow "<prefix>-<X.Y>" are listed; any other
// flavour is left unmapped.
var ubuntuKernelSources = map[string]string{
	"aws": "linux-aws", "azure": "linux-azure", "azure-fde": "linux-azure-fde",
	"gcp": "linux-gcp", "gke": "linux-gke", "gkeop": "linux-gkeop",
	"oracle": "linux-oracle", "ibm": "linux-ibm",
	"generic": "linux-hwe", "lowlatency": "linux-lowlatency-hwe",
}

// UbuntuKernelSource names the source package of an Ubuntu backported kernel
// binary whose source the inventory did not record (dpkg read through SSM or
// GCP OS Config), and the source version to ask at. ok is false when the
// binary is not one: no backport suffix, a suffix for another release, an
// unlisted flavour. The caller then keeps asking by the binary's own name, a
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
	prefix, ok := ubuntuKernelSources[flavour]
	if !ok {
		return "", "", false
	}
	return prefix + "-" + v[1], v[1] + v[2] + "-" + v[3] + "~" + v[4] + v[5], true
}
