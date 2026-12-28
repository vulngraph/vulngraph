package main

// planned is one package to record at each of its versions.
//
// Ecosystem is the inventory coordinate (osv.Package.Ecosystem) and Wire the
// ecosystem osv.Client sends for it: a Red Hat package is asked by the bare
// family and re-checked against its release on read. Debian is source-keyed,
// so Name is the SOURCE package osv.QueryFor asks by: libc6 → glibc,
// libbrotli1 → brotli, zlib1g → zlib, libssl3 → openssl, libsqlite3-0 →
// sqlite3, libcurl4 → curl. Red Hat is asked by binary name.
//
// Versions are real uploads: each is checked, at record time, to appear as an
// enumerated, introduced or fixed version in a record the recording read.
// Evidence names records fetched for that check alone, for a version no
// recorded answer's record names (Red Hat records enumerate no versions, so
// a version's own fix is named only by a record its answer leaves out).
type planned struct {
	Ecosystem, Wire, Name string
	Versions              []string
	Evidence              []string
}

// Ubuntu is not planned: its OSV data is CC-BY-SA 4.0 (corpus.ExcludedSources).
// The kernel slice is RHEL 9's kernel instead of an Ubuntu linux-aws one.
var plan = []planned{
	{"Debian:12", "Debian:12", "openssl", []string{"3.0.9-1", "3.0.11-1~deb12u2", "3.0.17-1~deb12u3", "3.0.22-1~deb12u2"}, nil},
	{"Debian:12", "Debian:12", "glibc", []string{"2.36-9", "2.36-9+deb12u4", "2.36-9+deb12u15"}, nil},
	{"Debian:12", "Debian:12", "brotli", []string{"1.0.9-2", "1.0.9-2+deb12u1"}, nil},
	{"Debian:12", "Debian:12", "sqlite3", []string{"3.40.1-2", "3.40.1-2+deb12u1", "3.40.1-2+deb12u2"}, nil},
	{"Debian:12", "Debian:12", "curl", []string{"7.88.1-10", "7.88.1-10+deb12u1", "7.88.1-10+deb12u5"}, nil},
	{"Debian:12", "Debian:12", "zlib", []string{"1:1.2.13.dfsg-1", "1:1.2.13.dfsg-1+deb12u1"}, nil},

	{"Debian:11", "Debian:11", "openssl", []string{"1.1.1k-1+deb11u1", "1.1.1n-0+deb11u5", "1.1.1w-0+deb11u1", "1.1.1w-0+deb11u8"}, nil},
	{"Debian:11", "Debian:11", "glibc", []string{"2.31-13", "2.31-13+deb11u5", "2.31-13+deb11u14"}, nil},
	{"Debian:11", "Debian:11", "brotli", []string{"1.0.9-2"}, nil},
	{"Debian:11", "Debian:11", "sqlite3", []string{"3.34.1-3", "3.34.1-3+deb11u1"}, nil},
	{"Debian:11", "Debian:11", "curl", []string{"7.74.0-1.3+deb11u2", "7.74.0-1.3+deb11u7", "7.74.0-1.3+deb11u16"}, nil},
	{"Debian:11", "Debian:11", "zlib", []string{"1:1.2.11.dfsg-2", "1:1.2.11.dfsg-2+deb11u2"}, nil},

	{"Red Hat:9", "Red Hat", "openssl-libs", []string{"1:3.0.1-43.el9_0", "1:3.0.7-27.el9", "1:3.2.2-6.el9_5"}, []string{"RHSA-2022:7288", "RHSA-2024:2447", "RHSA-2024:9333"}},
	{"Red Hat:9", "Red Hat", "glibc", []string{"2.34-60.el9_2.7", "2.34-100.el9_4.2", "2.34-125.el9_5.8"}, []string{"RHSA-2023:5453", "RHSA-2024:3339", "RHSA-2025:4244"}},
	{"Red Hat:9", "Red Hat", "libbrotli", []string{"1.0.9-9.el9_7"}, []string{"RHSA-2026:2042"}},
	{"Red Hat:9", "Red Hat", "sqlite-libs", []string{"3.34.1-6.el9_1", "3.34.1-7.el9_3", "3.34.1-9.el9_7"}, []string{"RHSA-2023:0339", "RHSA-2024:0465", "RHSA-2025:20936"}},
	{"Red Hat:9", "Red Hat", "libcurl-minimal", []string{"7.76.1-19.el9_1.1", "7.76.1-29.el9_4.1", "7.76.1-35.el9_7.3"}, []string{"RHSA-2023:0333", "RHSA-2024:5529", "RHSA-2026:1350"}},
	{"Red Hat:9", "Red Hat", "zlib", []string{"1.2.11-31.el9_0.1", "1.2.11-32.el9_0"}, []string{"RHSA-2022:4584", "RHSA-2022:7314"}},
	{"Red Hat:9", "Red Hat", "kernel", []string{"5.14.0-611.5.1.el9_7"}, []string{"RHSA-2025:20518"}},
}
