// Package web holds the HTTP plumbing shared by every route group: client
// address resolution behind a reverse proxy, rate limiting, HTTP Basic
// Auth for the human-facing pages, security headers, and request logging.
package web

import (
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"strings"
)

// ClientIPResolver works out the address of the client that originated a
// request. Forwarding headers are only believed when the direct peer is a
// configured trusted proxy, because any client can send them.
type ClientIPResolver struct {
	trusted []netip.Prefix
	header  string // "", "X-Real-IP", or "X-Forwarded-For"
}

// NewClientIPResolver builds a resolver. trustedProxies are CIDRs (or
// bare addresses) of reverse proxies allowed to report the client
// address; header names which header they report it in. With no trusted
// proxies, or no header, the TCP peer address is always used.
func NewClientIPResolver(trustedProxies []string, header string) (*ClientIPResolver, error) {
	r := &ClientIPResolver{}
	switch http.CanonicalHeaderKey(header) {
	case "":
	case "X-Real-Ip":
		r.header = "X-Real-IP"
	case "X-Forwarded-For":
		r.header = "X-Forwarded-For"
	default:
		return nil, fmt.Errorf("client_ip_header must be \"X-Real-IP\" or \"X-Forwarded-For\", got %q", header)
	}
	for _, s := range trustedProxies {
		p, err := netip.ParsePrefix(s)
		if err != nil {
			a, aerr := netip.ParseAddr(s)
			if aerr != nil {
				return nil, fmt.Errorf("trusted_proxies: invalid address or CIDR %q", s)
			}
			p = netip.PrefixFrom(a, a.BitLen())
		}
		r.trusted = append(r.trusted, p.Masked())
	}
	return r, nil
}

// ClientIP returns the originating client address for r.
func (c *ClientIPResolver) ClientIP(r *http.Request) string {
	peer := peerAddr(r)
	if c == nil || c.header == "" || !c.isTrusted(peer) {
		return peer
	}
	var candidate string
	switch c.header {
	case "X-Real-IP":
		candidate = strings.TrimSpace(r.Header.Get("X-Real-IP"))
	case "X-Forwarded-For":
		// Each trusted proxy appends the address it saw, so walk from the
		// right past every trusted hop; the first untrusted entry is the
		// client. Anything left of it is whatever the client chose to send.
		// An unparsable hop stops the walk and falls back to the peer.
		var hops []string
		for _, v := range r.Header.Values("X-Forwarded-For") {
			hops = append(hops, strings.Split(v, ",")...)
		}
		for i := len(hops) - 1; i >= 0; i-- {
			a, err := netip.ParseAddr(strings.TrimSpace(hops[i]))
			if err != nil {
				return peer
			}
			a = a.Unmap()
			candidate = a.String()
			if !c.isTrusted(candidate) {
				break
			}
		}
	}
	if a, err := netip.ParseAddr(candidate); err == nil {
		return a.Unmap().String()
	}
	return peer
}

func (c *ClientIPResolver) isTrusted(addr string) bool {
	a, err := netip.ParseAddr(addr)
	if err != nil {
		return false
	}
	a = a.Unmap()
	for _, p := range c.trusted {
		if p.Contains(a) {
			return true
		}
	}
	return false
}

func peerAddr(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		host = r.RemoteAddr
	}
	if a, err := netip.ParseAddr(host); err == nil {
		return a.Unmap().String()
	}
	return host
}
