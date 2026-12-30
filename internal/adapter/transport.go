package adapter

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"io"
	"mime"
	"net"
	"net/http"
	"net/url"
	"strings"

	"codeberg.org/miekg/dns"
)

// Exchange sends a DNS question to a literal resolver on the named interface.
func Exchange(ctx context.Context, network, endpoint, ifaceName string, q *dns.Msg) (*dns.Msg, error) {
	return ExchangeObserved(ctx, network, endpoint, ifaceName, q, nil)
}

// ExchangeObserved calls attempt at each actual transport attempt, including TCP retry.
func ExchangeObserved(ctx context.Context, network, endpoint, ifaceName string, q *dns.Msg, attempt func(string)) (*dns.Msg, error) {
	if network != "udp" && network != "tcp" {
		return nil, fmt.Errorf("unsupported transport %q", network)
	}
	if q == nil || len(q.Question) != 1 {
		return nil, fmt.Errorf("exactly one question required")
	}
	host, _, err := net.SplitHostPort(endpoint)
	if err != nil {
		return nil, err
	}
	ip := net.ParseIP(host)
	if ip == nil {
		return nil, fmt.Errorf("resolver must be a literal address")
	}
	iface, err := net.InterfaceByName(ifaceName)
	if err != nil {
		return nil, fmt.Errorf("interface %q: %w", ifaceName, err)
	}
	family := "6"
	if ip.To4() != nil {
		family = "4"
	}
	exchange := func(network string) (*dns.Msg, error) {
		if attempt != nil {
			attempt(network)
		}
		conn, err := (&net.Dialer{Control: interfaceControl(iface)}).DialContext(ctx, network+family, endpoint)
		if err != nil {
			return nil, err
		}
		defer conn.Close()
		stop := context.AfterFunc(ctx, func() { conn.Close() })
		defer stop()
		r, _, err := dns.NewClient().ExchangeWithConn(ctx, q, conn)
		if err != nil {
			return nil, err
		}
		if err := validateResponse(q, r); err != nil {
			return nil, err
		}
		return r, nil
	}
	r, err := exchange(network)
	if err != nil {
		return nil, err
	}
	if network == "udp" && r.Truncated {
		r, err = exchange("tcp")
		if err != nil {
			return nil, err
		}
	}
	if r.Truncated {
		return nil, fmt.Errorf("truncated TCP response")
	}
	return r, nil
}

// DoH sends DNS messages to an HTTPS endpoint through an explicit bootstrap address.
// It never uses the system DNS resolver or an HTTP proxy.
type DoH struct {
	endpoint  string
	transport *http.Transport
	client    *http.Client
}

func NewDoH(endpoint, bootstrap string, roots *x509.CertPool) (*DoH, error) {
	u, err := url.Parse(endpoint)
	if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil || u.Fragment != "" {
		return nil, fmt.Errorf("invalid HTTPS resolver URL")
	}
	host, _, err := net.SplitHostPort(bootstrap)
	if err != nil || net.ParseIP(host) == nil {
		return nil, fmt.Errorf("bootstrap must be a literal IP and port")
	}
	tr := &http.Transport{TLSClientConfig: &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS12}, DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "tcp", bootstrap)
	}}
	return &DoH{endpoint: endpoint, transport: tr, client: &http.Client{Transport: tr, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}}, nil
}

func (d *DoH) Close() { d.transport.CloseIdleConnections() }
func (d *DoH) Exchange(ctx context.Context, q *dns.Msg) (*dns.Msg, error) {
	return d.ExchangeObserved(ctx, q, nil)
}

// ExchangeObserved calls attempt when the service HTTP request starts.
func (d *DoH) ExchangeObserved(ctx context.Context, q *dns.Msg, attempt func(string)) (*dns.Msg, error) {
	if q == nil || len(q.Question) != 1 {
		return nil, fmt.Errorf("exactly one question required")
	}
	if err := q.Pack(); err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, d.endpoint, bytes.NewReader(q.Data[2:]))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/dns-message")
	req.Header.Set("Accept", "application/dns-message")
	if attempt != nil {
		attempt("doh")
	}
	resp, err := d.client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("DoH HTTP status %d", resp.StatusCode)
	}
	media, _, err := mime.ParseMediaType(resp.Header.Get("Content-Type"))
	if err != nil || media != "application/dns-message" {
		return nil, fmt.Errorf("invalid DoH content type")
	}
	wire, err := io.ReadAll(io.LimitReader(resp.Body, 65536))
	if err != nil {
		return nil, err
	}
	if len(wire) > 65535 {
		return nil, fmt.Errorf("oversized DNS response")
	}
	r := &dns.Msg{Data: append(make([]byte, 2), wire...)}
	if err := r.Unpack(); err != nil {
		return nil, err
	}
	if err := validateResponse(q, r); err != nil {
		return nil, err
	}
	if r.Truncated {
		return nil, fmt.Errorf("truncated DoH response")
	}
	return r, nil
}

func validateResponse(q, r *dns.Msg) error {
	if !r.Response || r.ID != q.ID || r.Opcode != q.Opcode || len(r.Question) != 1 || !strings.EqualFold(r.Question[0].Header().Name, q.Question[0].Header().Name) || r.Question[0].Header().Class != q.Question[0].Header().Class || dns.RRToType(r.Question[0]) != dns.RRToType(q.Question[0]) {
		return fmt.Errorf("unrelated DNS response")
	}
	return nil
}
