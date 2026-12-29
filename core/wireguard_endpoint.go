package core

import (
	"net"
	"strings"
)

// selectWireguardEndpointIP picks a resolved endpoint IP according to the
// panel's per-outbound domain strategy (Force* family).
//
// A nil result means the lookup returned no address of the requested family;
// callers must not silently fall back to the other family in that case. Empty
// or ForceIP keeps the legacy IPv4-first preference.
func selectWireguardEndpointIP(ips []net.IP, strategy string) net.IP {
	if len(ips) == 0 {
		return nil
	}

	var v4, v6 net.IP
	for _, ip := range ips {
		if ip == nil {
			continue
		}
		if ip.To4() != nil {
			if v4 == nil {
				v4 = ip
			}
		} else if v6 == nil {
			v6 = ip
		}
	}

	switch strings.ToLower(strings.TrimSpace(strategy)) {
	case "forceipv4":
		return v4
	case "forceipv6":
		return v6
	case "forceipv4v6":
		if v4 != nil {
			return v4
		}
		return v6
	case "forceipv6v4":
		if v6 != nil {
			return v6
		}
		return v4
	default:
		if v4 != nil {
			return v4
		}
		if v6 != nil {
			return v6
		}
		return ips[0]
	}
}
