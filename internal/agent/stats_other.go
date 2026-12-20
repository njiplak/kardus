//go:build !unix

package agent

func diskStats(path string) (totalBytes, freeBytes int64) { return 0, 0 }
func processAlive(pid int) bool                           { return true }
