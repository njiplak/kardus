//go:build !unix

package config

import "os"

// Kardus targets darwin and linux (docs/01-architecture.md section 5). Other platforms
// build without cross-process locking; the atomic rename still prevents torn files.
func lockFile(*os.File) error   { return nil }
func unlockFile(*os.File) error { return nil }
