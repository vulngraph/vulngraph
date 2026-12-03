# Licence texts supplied for packages that ship none

`collect-licenses.sh` stops the image build when a bundled package has no
licence file. A package listed here declares its licence in `package.json` but
its published tarball carries no licence text, so the text is supplied from the
upstream repository instead.

Add an entry only after checking the upstream source, and record where the text
came from. The collector uses an entry only when the installed package has no
licence file of its own, and fails when an entry names a package that is not
installed, so a stale entry cannot linger.

| Package | Declared | Text taken from |
| --- | --- | --- |
| `npm/react-compiler-runtime` | MIT | `LICENSE` at the root of `facebook/react`; the package lives in `compiler/packages/react-compiler-runtime` there and has no licence file of its own |
