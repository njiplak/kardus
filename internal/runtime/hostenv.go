package runtime

import (
	"strings"
)

// Env keys that change how the host-side podman process, glibc, or the Go runtime behave.
// Exec places box env values in the podman child environment (docs/02 section 6), and the
// box can rewrite /run/kardus/env because it runs as container root. Forwarding these keys
// would let a semi-trusted box steer a host process (for example LD_PRELOAD or
// CONTAINERS_CONF), which crosses from the box into the host SSH account.
var (
	hostReservedEnvPrefixes = []string{
		"LD_", "DYLD_", "CONTAINERS_", "CONTAINER_", "PODMAN_", "BUILDAH_", "STORAGE_",
		"XDG_", "DBUS_", "SYSTEMD_", "LISTEN_", "SSL_", "LC_",
		// Runtime-internal keys such as podman's _CONTAINERS_USERNS_CONFIGURED re-exec state.
		"_",
	}
	hostReservedEnvNames = map[string]struct{}{
		"PATH": {}, "HOME": {}, "TMPDIR": {}, "SHELL": {}, "USER": {}, "LOGNAME": {}, "IFS": {},
		"ENV": {}, "BASH_ENV": {}, "LANG": {}, "TZ": {}, "TZDIR": {}, "NOTIFY_SOCKET": {},
		// glibc's list of variables it ignores for setuid programs.
		"GCONV_PATH": {}, "GETCONF_DIR": {}, "GLIBC_TUNABLES": {}, "HOSTALIASES": {}, "LOCALDOMAIN": {},
		"LOCPATH": {}, "MALLOC_TRACE": {}, "NIS_PATH": {}, "NLSPATH": {}, "RESOLV_HOST_CONF": {}, "RES_OPTIONS": {},
		// Go runtime settings read by podman itself.
		"GODEBUG": {}, "GOGC": {}, "GOMAXPROCS": {}, "GOMEMLIMIT": {}, "GOTRACEBACK": {},
		// Registry, socket, and proxy settings of the containers libraries.
		"REGISTRY_AUTH_FILE": {}, "REGISTRIES_CONFIG_PATH": {}, "DOCKER_CONFIG": {}, "DOCKER_HOST": {},
		"CDI_SPEC_DIRS": {}, "HTTP_PROXY": {}, "HTTPS_PROXY": {}, "NO_PROXY": {}, "ALL_PROXY": {},
		"http_proxy": {}, "https_proxy": {}, "no_proxy": {}, "all_proxy": {},
	}
)

// SplitHostSafeEnv separates box env entries that are safe to place in the host podman
// process environment from entries that are reserved for the host. A key is reserved when
// it is on the list above or already set in hostEnv (the agent's own environment), so a
// box value can never replace a value the host process relies on. Reserved entries stay
// readable inside the box through /run/kardus/env and the image profile script.
func SplitHostSafeEnv(env []EnvVar, hostEnv []string) (safe []EnvVar, skipped []string) {
	present := make(map[string]struct{}, len(hostEnv))
	for _, kv := range hostEnv {
		k, _, _ := strings.Cut(kv, "=")
		present[k] = struct{}{}
	}
	for _, e := range env {
		if _, ok := present[e.Key]; ok || isHostReservedEnv(e.Key) {
			skipped = append(skipped, e.Key)
			continue
		}
		safe = append(safe, e)
	}
	return safe, skipped
}

func isHostReservedEnv(key string) bool {
	if _, ok := hostReservedEnvNames[key]; ok {
		return true
	}
	for _, p := range hostReservedEnvPrefixes {
		if strings.HasPrefix(key, p) {
			return true
		}
	}
	return false
}
