package version

// Build-time metadata overridden via -ldflags on release builds.
var (
	Version = "0.1.0-dev"
	Commit  = "none"
)

// Wire protocol and OCI label schema versions supported by this binary.
const (
	ProtocolMin = 1
	ProtocolMax = 1
	LabelSchema = 1
)
