module filippo.io/age

go 1.25.0

// Release build version.
toolchain go1.27.0

tool (
	filippo.io/age/cmd/age
	filippo.io/age/cmd/age-inspect
	filippo.io/age/cmd/age-keygen
	filippo.io/age/cmd/age-plugin-batchpass
	filippo.io/age/extra/age-plugin-tag
	filippo.io/age/extra/age-plugin-pq
)

require (
	filippo.io/edwards25519 v1.2.0
	filippo.io/hpke v0.4.0
	filippo.io/nistec v0.0.4
	golang.org/x/crypto v0.55.0
	golang.org/x/sys v0.47.0
	golang.org/x/term v0.45.0
)

// Test dependencies.
require (
	c2sp.org/CCTV/age v0.0.0-20260829155415-4448f2097b2d
	github.com/rogpeppe/go-internal v1.16.0
	golang.org/x/tools v0.49.0 // indirect
)
