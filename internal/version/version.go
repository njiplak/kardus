package version

import "strings"

// Build-time metadata overridden via -ldflags on release builds.
var (
	Version = "0.1.0-dev"
	Commit  = "none"

	// MinisignPublicKey is the release signing public key (minisign text format) that the
	// CLI uses to check host agent binaries before uploading them
	// (docs/04-cli-and-host-protocol.md section 3.1). Release builds set it with
	// -ldflags "-X ilzam.dev/kardus/internal/version.MinisignPublicKey=<key>".
	MinisignPublicKey = ""

	// ReleaseBaseURL is where the CLI downloads host agent binaries and signatures:
	// <ReleaseBaseURL>/v<Version>/kardus-linux-<arch>[.minisig]. Empty disables downloads.
	ReleaseBaseURL = ""
)

// Wire protocol and OCI label schema versions supported by this binary.
const (
	ProtocolMin = 1
	ProtocolMax = 1
	LabelSchema = 1
)

// IsDev reports whether this is an unreleased development build.
func IsDev() bool { return strings.HasSuffix(Version, "-dev") }
