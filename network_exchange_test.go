package namely

import (
	"codeberg.org/miekg/dns"
	"codeberg.org/miekg/dns/dnsutil"
	"context"
	"io"
	"net"
	"runtime"
	"testing"
	"time"
)

func TestNetworkExchangeGatesService(t *testing.T) {
	pc, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	queries := make(chan struct{}, 2)
	srv := &dns.Server{PacketConn: pc, Handler: dns.HandlerFunc(func(ctx context.Context, w dns.ResponseWriter, q *dns.Msg) {
		queries <- struct{}{}
		r := dnsutil.SetReply(q)
		r.Rcode = dns.RcodeServerFailure
		_ = r.Pack()
		_, _ = io.Copy(w, r)
	})}
	go srv.ListenAndServe()
	defer srv.Shutdown(context.Background())
	old := gatewayHardwareAddress
	defer func() { gatewayHardwareAddress = old }()
	gatewayHardwareAddress = func(context.Context, string) (net.HardwareAddr, error) { return net.ParseMAC("02:00:00:00:00:02") }
	n := Network{Resolver: "127.0.0.1", Identity: Identity{GatewayMAC: "02:00:00:00:00:01"}}
	q := dnsutil.SetQuestion(new(dns.Msg), "service.example.test.", dns.TypeA)
	iface := "lo0"
	if runtime.GOOS == "linux" {
		iface = "lo"
	}
	if runtime.GOOS != "linux" && runtime.GOOS != "darwin" {
		t.Skip("interface binding unavailable")
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	_, confirmed, _ := exchangeNetwork(ctx, n, pc.LocalAddr().String(), iface, q)
	if confirmed {
		t.Fatal("foreign network confirmed")
	}
	select {
	case <-queries:
		t.Fatal("service queried before identity")
	default:
	}
	gatewayHardwareAddress = func(context.Context, string) (net.HardwareAddr, error) { return net.ParseMAC("02:00:00:00:00:01") }
	r, confirmed, err := exchangeNetwork(ctx, n, pc.LocalAddr().String(), iface, q)
	if !confirmed || err != nil || r.Rcode != dns.RcodeServerFailure {
		t.Fatalf("confirmed=%v reply=%v err=%v", confirmed, r, err)
	}
}
