package main

import (
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"testing"
)

func TestParseDefaultRoute(t *testing.T) {
	r, err := parseDefaultRoute([]byte("default via 169.254.1.1 dev eth0 \n"))
	if err != nil || r.Via != "169.254.1.1" || r.Dev != "eth0" {
		t.Fatalf("parseDefaultRoute = %+v, %v", r, err)
	}
	r, err = parseDefaultRoute([]byte("default dev clawpatrol0 scope link\n"))
	if err != nil || r.Via != "" || r.Dev != "clawpatrol0" {
		t.Fatalf("parseDefaultRoute(no via) = %+v, %v", r, err)
	}
	if _, err := parseDefaultRoute(nil); err == nil {
		t.Fatal("empty output parsed")
	}
	r, err = parseDefaultRoute([]byte("default via 10.47.0.1 dev eth0 onlink\ndefault via 10.99.0.1 dev eth1 metric 100\n"))
	if err != nil || r != (linuxDefaultRoute{Via: "10.47.0.1", Dev: "eth0", OnLink: true}) {
		t.Fatalf("parseDefaultRoute(onlink) = %+v, %v", r, err)
	}
}

func TestUnderlayRoutingArgs(t *testing.T) {
	got := underlayTableArgs("-4", linuxDefaultRoute{Via: "169.254.1.1", Dev: "eth0"}, 111, "111")
	want := "ip -4 route replace default via 169.254.1.1 dev eth0 table 111 proto 111"
	if strings.Join(got, " ") != want {
		t.Fatalf("underlayTableArgs = %q, want %q", strings.Join(got, " "), want)
	}
	got = underlayTableArgs("-6", linuxDefaultRoute{Dev: "eth0"}, 111, "111")
	if slices.Contains(got, "via") {
		t.Fatalf("underlayTableArgs without a gateway = %q", got)
	}
	got = underlayTableArgs("-4", linuxDefaultRoute{Via: "10.47.0.1", Dev: "eth0", OnLink: true}, 111, "111")
	if got[len(got)-1] != "onlink" {
		t.Fatalf("underlayTableArgs lost onlink: %v", got)
	}

	rules := markRuleArgs("-4", 111, 111)
	if len(rules) != len(bridgeMarkRulePrefs) {
		t.Fatalf("markRuleArgs returned %d rules", len(rules))
	}
	if got := strings.Join(rules[0], " "); got != "ip -4 rule add pref 90 fwmark 0x6f lookup main suppress_prefixlength 0" {
		t.Fatalf("suppress rule = %q", got)
	}
	if got := strings.Join(rules[1], " "); got != "ip -4 rule add pref 91 fwmark 0x6f lookup 111" {
		t.Fatalf("table rule = %q", got)
	}
	if got := strings.Join(rules[2], " "); got != "ip -4 rule add pref 92 fwmark 0x6f unreachable" {
		t.Fatalf("unreachable rule = %q", got)
	}
}

func TestRuleShowHas(t *testing.T) {
	out := "0:\tfrom all lookup local\n" +
		"90:\tfrom all fwmark 0x6f lookup main suppress_prefixlength 0\n" +
		"91:\tfrom all fwmark 0x6f lookup 111\n" +
		"92:\tfrom all fwmark 0x6f unreachable\n" +
		"32766:\tfrom all lookup main\n"
	for _, args := range markRuleArgs("-4", 111, 111) {
		if !ruleShowHas(out, args) {
			t.Fatalf("existing rule %v not found", args)
		}
	}
	if ruleShowHas(out, markRuleArgs("-4", 112, 111)[1]) {
		t.Fatal("rule with another mark matched")
	}
	pref9 := slices.Clone(markRuleArgs("-4", 111, 111)[1])
	pref9[slices.Index(pref9, "pref")+1] = "9"
	if ruleShowHas(out, pref9) {
		t.Fatal("pref prefix matched another pref")
	}
}

func TestRuleShowHasExactMark(t *testing.T) {
	out := "91:\tfrom all fwmark 0x6f0 lookup 111\n"
	if ruleShowHas(out, markRuleArgs("-4", 0x6f, 111)[1]) {
		t.Fatal("mark 0x6f matched a rule for 0x6f0")
	}
}

func TestRuleShowHasChecksLookupTable(t *testing.T) {
	out := "90:\tfrom all fwmark 0x6f lookup 112\n" +
		"91:\tfrom all fwmark 0x6f lookup 112\n" +
		"92:\tfrom all fwmark 0x6f lookup 111\n"
	for i, args := range markRuleArgs("-4", 0x6f, 111) {
		if ruleShowHas(out, args) {
			t.Fatalf("rule %d %v matched a rule with another action", i, args)
		}
	}
}

func TestOtherDefaultRouteDelArgs(t *testing.T) {
	out := []byte("default dev clawpatrol0 scope link \n" +
		"default via 10.244.0.1 dev eth0 proto dhcp src 10.244.0.5 metric 100 \n" +
		"default dev lo proto 111 scope link metric 4294967295 \n" +
		"default via fe80::1 dev eth1 proto ra metric 1024 expires 1789sec hoplimit 64 pref medium\n" +
		"default proto static metric 200 \n\tnexthop via 10.0.0.1 dev eth0 weight 1 \n" +
		"default proto static \n\tnexthop via 10.0.0.1 dev eth0 weight 1 \n")
	got := otherDefaultRouteDelArgs("-4", out, "clawpatrol0", "lo")
	want := [][]string{
		{"ip", "-4", "route", "del", "default", "via", "10.244.0.1", "dev", "eth0", "metric", "100"},
		{"ip", "-4", "route", "del", "default", "via", "fe80::1", "dev", "eth1", "metric", "1024"},
		{"ip", "-4", "route", "del", "default", "metric", "200"},
	}
	if fmt.Sprint(got) != fmt.Sprint(want) {
		t.Fatalf("otherDefaultRouteDelArgs =\n%v\nwant\n%v", got, want)
	}
}

func TestValidateBridgeFwmark(t *testing.T) {
	for _, ok := range []int{1, 111, 0x1000, 0xffffffff} {
		if err := validateBridgeFwmark(ok); err != nil {
			t.Errorf("validateBridgeFwmark(%d) = %v", ok, err)
		}
	}
	for _, bad := range []int{0, -1, 253, 254, 255, 0x100000000} {
		if err := validateBridgeFwmark(bad); err == nil {
			t.Errorf("validateBridgeFwmark(%d) accepted", bad)
		}
	}
}

func TestFirstDefaultRoute(t *testing.T) {
	out := []byte("default dev clawpatrol0 scope link \n" +
		"default via 10.244.0.1 dev eth0 \n" +
		"default dev lo proto 111 scope link metric 4294967295 \n")
	r, ok := firstDefaultRoute(out, "clawpatrol0", "lo")
	if !ok || r.Dev != "eth0" || r.Via != "10.244.0.1" {
		t.Fatalf("firstDefaultRoute = %+v, %t; want the eth0 route", r, ok)
	}
	if _, ok := firstDefaultRoute([]byte("default dev lo metric 4294967295\n"), "lo"); ok {
		t.Fatal("only a skipped route, but got one")
	}
	if got := strings.Join(fallbackDefaultArgs("111"), " "); got != "ip -4 route replace default dev lo metric 4294967295 proto 111" {
		t.Fatalf("fallbackDefaultArgs = %q", got)
	}
}

func TestBridgeTunnelSplitCIDRs(t *testing.T) {
	peer := netip.MustParseAddr("10.55.0.7")
	gw := netip.MustParseAddr("10.55.0.1")
	got := bridgeTunnelSplitCIDRs([]string{
		"10.244.1.0/16", // masked
		"10.244.0.0/16", // duplicate after masking
		"bad",           // skipped
		"10.55.0.0/24",  // contains a tunnel address
		"fd00:10::/64",  // no IPv6 underlay
		"10.96.0.0/12",
	}, []netip.Addr{peer, gw}, true, false)
	if fmt.Sprint(got) != "[10.244.0.0/16 10.96.0.0/12]" {
		t.Fatalf("got %v", got)
	}
	if got := bridgeTunnelSplitCIDRs([]string{"fd00:10::/64"}, nil, true, true); fmt.Sprint(got) != "[fd00:10::/64]" {
		t.Fatalf("IPv6 with an underlay: %v", got)
	}
	if got := bridgeTunnelSplitCIDRs([]string{"10.96.0.0/12", "fd00:10::/64"}, nil, false, true); fmt.Sprint(got) != "[fd00:10::/64]" {
		t.Fatalf("no IPv4 underlay: %v", got)
	}
}

func TestTunnelSplitRouteArgs(t *testing.T) {
	under := linuxDefaultRoute{Via: "10.0.1.97", Dev: "eth0", OnLink: true}
	for _, tc := range []struct {
		action, cidr, want string
	}{
		{"replace", "10.244.0.0/16", "ip -4 route replace 10.244.0.0/16 via 10.0.1.97 dev eth0 proto 111 metric 42760 onlink"},
		{"del", "10.244.0.0/16", "ip -4 route del 10.244.0.0/16 dev eth0 proto 111 metric 42760"},
		{"replace", "fd00:10::/64", "ip -6 route replace fd00:10::/64 via 10.0.1.97 dev eth0 proto 111 metric 42760 onlink"},
	} {
		got := strings.Join(tunnelSplitRouteArgs(tc.action, netip.MustParsePrefix(tc.cidr), under, "111"), " ")
		if got != tc.want {
			t.Fatalf("%s %s = %q, want %q", tc.action, tc.cidr, got, tc.want)
		}
	}
}

func TestTunnelSplitRouteSummary(t *testing.T) {
	route4 := linuxDefaultRoute{Via: "169.254.172.1", Dev: "v4if0"}
	route6 := linuxDefaultRoute{Via: "fe80::1", Dev: "eth0"}
	cidrs := []netip.Prefix{
		netip.MustParsePrefix("10.244.0.0/16"),
		netip.MustParsePrefix("2600:1f14::/56"),
		netip.MustParsePrefix("10.96.0.0/12"),
	}
	for _, tc := range []struct {
		name  string
		cidrs []netip.Prefix
		r6    linuxDefaultRoute
		want  string
	}{
		{"both families", cidrs, route6, "[10.244.0.0/16 10.96.0.0/12] via 169.254.172.1 dev v4if0; [2600:1f14::/56] via fe80::1 dev eth0"},
		{"IPv6 only", cidrs[1:2], route6, "[2600:1f14::/56] via fe80::1 dev eth0"},
		{"no next hop", cidrs[1:2], linuxDefaultRoute{Dev: "eth0"}, "[2600:1f14::/56] dev eth0"},
	} {
		if got := tunnelSplitRouteSummary(tc.cidrs, route4, tc.r6); got != tc.want {
			t.Fatalf("%s: got %q, want %q", tc.name, got, tc.want)
		}
	}
}
