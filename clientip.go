package goauth

import (
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"strings"
)

// trustedProxies holds the networks whose X-Forwarded-For entries are
// believed.
type trustedProxies []netip.Prefix

// parseTrustedProxies accepts CIDR prefixes ("10.0.0.0/8") and bare
// addresses ("2001:db8::1").
func parseTrustedProxies(entries []string) (trustedProxies, error) {
	out := make(trustedProxies, 0, len(entries))
	for _, e := range entries {
		p, err := netip.ParsePrefix(e)
		if err != nil {
			addr, aerr := netip.ParseAddr(e)
			if aerr != nil {
				return nil, fmt.Errorf("%w: trusted proxy %q is not a CIDR prefix or an IP address", ErrInvalidConfig, e)
			}
			p = netip.PrefixFrom(addr.Unmap(), addr.Unmap().BitLen())
		}
		// contains unmaps the addresses it checks, so an IPv4-mapped
		// prefix ("::ffff:10.0.0.0/104") is stored as its IPv4 prefix.
		if p.Addr().Is4In6() && p.Bits() >= 96 {
			p = netip.PrefixFrom(p.Addr().Unmap(), p.Bits()-96)
		}
		out = append(out, p.Masked())
	}
	return out, nil
}

func (t trustedProxies) contains(addr netip.Addr) bool {
	addr = addr.Unmap()
	for _, p := range t {
		if p.Contains(addr) {
			return true
		}
	}
	return false
}

// clientIP returns the client's address. It is the TCP peer unless the
// peer is a trusted proxy; then X-Forwarded-For is read right to left,
// skipping trusted hops, and the first untrusted entry is the client. A
// malformed entry stops the walk at the last trusted hop, since anything
// further left may have been written by the client.
func (a *Auth) clientIP(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		host = r.RemoteAddr
	}
	peer, err := netip.ParseAddr(host)
	if err != nil {
		return host
	}
	peer = peer.Unmap()
	if !a.proxies.contains(peer) {
		if len(a.proxies) == 0 && r.Header.Get("X-Forwarded-For") != "" {
			a.warnForwardedFor.Do(func() {
				a.logger.WarnContext(r.Context(), "goauth: X-Forwarded-For ignored because TrustedProxies is empty; "+
					"behind a proxy every client shares its IP and rate limits")
			})
		}
		return peer.String()
	}
	hops := strings.Split(strings.Join(r.Header.Values("X-Forwarded-For"), ","), ",")
	client := peer
	for i := len(hops) - 1; i >= 0; i-- {
		addr, err := parseHop(strings.TrimSpace(hops[i]))
		if err != nil {
			break
		}
		client = addr.Unmap()
		if !a.proxies.contains(client) {
			break
		}
	}
	return client.String()
}

// parseHop parses an X-Forwarded-For entry: an address, or an address with
// a port ("203.0.113.5:51234", "[2001:db8::1]:443"), as some proxies write.
func parseHop(hop string) (netip.Addr, error) {
	if addr, err := netip.ParseAddr(hop); err == nil {
		return addr, nil
	}
	ap, err := netip.ParseAddrPort(hop)
	if err != nil {
		return netip.Addr{}, err
	}
	return ap.Addr(), nil
}

// rateLimitIP is the client IP as a rate-limit key. IPv6 clients are
// grouped by /64, the usual allocation for one site, so rotating
// addresses inside it does not get a fresh limit.
func (a *Auth) rateLimitIP(r *http.Request) string {
	ip := a.clientIP(r)
	addr, err := netip.ParseAddr(ip)
	if err != nil || addr.Is4() {
		return ip
	}
	return netip.PrefixFrom(addr, 64).Masked().String()
}
