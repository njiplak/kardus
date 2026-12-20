package spec

import (
	"maps"
	"slices"
)

// Closed MCP action table (docs/03-config-kardus-yml.md section 6.3).
const (
	MCPActionBoxList              = "box.list"
	MCPActionBoxCreate            = "box.create"
	MCPActionBoxStart             = "box.start"
	MCPActionBoxStop              = "box.stop"
	MCPActionBoxRun               = "box.run"
	MCPActionBoxRemove            = "box.remove"
	MCPActionBoxRemoveWithVolumes = "box.remove_with_volumes"
)

var validMCPActions = map[string]struct{}{
	MCPActionBoxList:              {},
	MCPActionBoxCreate:            {},
	MCPActionBoxStart:             {},
	MCPActionBoxStop:              {},
	MCPActionBoxRun:               {},
	MCPActionBoxRemove:            {},
	MCPActionBoxRemoveWithVolumes: {},
}

// IsValidMCPAction checks whether action is in the closed MCP action table.
func IsValidMCPAction(action string) bool {
	_, ok := validMCPActions[action]
	return ok
}

// MCPActions returns the closed MCP action table in sorted order.
func MCPActions() []string {
	return slices.Sorted(maps.Keys(validMCPActions))
}
