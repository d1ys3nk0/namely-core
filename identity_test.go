package namely

import (
	"context"
	"io"
	"net"
	"net/netip"
	"runtime"
	"testing"
	"time"

	"codeberg.org/miekg/dns"
	"codeberg.org/miekg/dns/dnsutil"
	"codeberg.org/miekg/dns/rdata"
)

func TestDNSIdentityUsesExpectedRecord(t *testing.T) {
	pc, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	srv := &dns.Server{PacketConn: pc, Handler: dns.HandlerFunc(func(ctx context.Context, w dns.ResponseWriter, q *dns.Msg) {
		reply := dnsutil.SetReply(q)
		reply.Answer = []dns.RR{&dns.A{Hdr: dns.Header{Name: q.Question[0].Header().Name, Class: dns.ClassINET, TTL: 1}, A: rdata.A{Addr: netip.MustParseAddr("192.0.2.4")}}}
		if err := reply.Pack(); err != nil {
			t.Error(err)
			return
		}
		_, _ = io.Copy(w, reply)
	})}
	go srv.ListenAndServe()
	defer srv.Shutdown(context.Background())
	iface := "lo0"
	if runtime.GOOS == "linux" {
		iface = "lo"
	}
	if runtime.GOOS != "linux" && runtime.GOOS != "darwin" {
		t.Skip("interface binding unsupported")
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	id := DNSRecord{Name: "control.example.test", Value: "192.0.2.4"}
	if err := VerifyDNSIdentity(ctx, pc.LocalAddr().String(), iface, id); err != nil {
		t.Fatal(err)
	}
	id.Value = "192.0.2.5"
	if err := VerifyDNSIdentity(ctx, pc.LocalAddr().String(), iface, id); err == nil {
		t.Fatal("foreign control identity accepted")
	}
}

func TestGatewayIdentityRejectsForeignNetwork(t *testing.T) {
	old := gatewayHardwareAddress
	gatewayHardwareAddress = func(context.Context, string) (net.HardwareAddr, error) {
		return net.ParseMAC("02:00:00:00:00:02")
	}
	defer func() { gatewayHardwareAddress = old }()
	network := Network{Identity: Identity{GatewayMAC: "02:00:00:00:00:01"}}
	if err := VerifyNetworkIdentity(context.Background(), network, "example0"); err == nil {
		t.Fatal("foreign gateway accepted")
	}
}

func TestDNSIdentityTimeoutAndWrongInterface(t *testing.T) {
	pc, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer pc.Close()
	iface := "lo0"
	if runtime.GOOS == "linux" {
		iface = "lo"
	}
	if runtime.GOOS != "linux" && runtime.GOOS != "darwin" {
		t.Skip("interface binding unsupported")
	}
	identity := DNSRecord{Name: "control.example.test", Value: "192.0.2.4"}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Millisecond)
	defer cancel()
	if err := VerifyDNSIdentity(ctx, pc.LocalAddr().String(), iface, identity); err == nil {
		t.Fatal("timed out identity accepted")
	}
	if err := VerifyDNSIdentity(context.Background(), pc.LocalAddr().String(), "namely-no-such-interface", identity); err == nil {
		t.Fatal("wrong interface accepted")
	}
}
