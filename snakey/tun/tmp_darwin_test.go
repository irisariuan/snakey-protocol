package tun

import (
	"net/netip"
	"os/exec"
	"testing"
)

func TestDarwinTmpProbe(t *testing.T) {
	rootTest(t)
	sh := func(c string) {
		out, err := exec.Command("sh", "-c", c).CombinedOutput()
		t.Logf("$ %s\n%s(%v)", c, out, err)
	}
	sh("sw_vers; ifconfig -a inet6; netstat -rn -f inet6 | head -30")
	for _, mtu := range []int{1400, 1200} {
		d, err := Open("", mtu)
		if err != nil {
			t.Fatal(err)
		}
		if err := d.Configure(Settings{MTU: mtu, Addresses: []netip.Prefix{netip.MustParsePrefix("10.99.0.2/32")}}); err != nil {
			t.Fatal(err)
		}
		n := d.Name()
		try := func(p string) {
			sh("route -n add -inet6 -net " + p + " -interface " + n + "; route -n get -inet6 ${p%%/*}1 2>&1 | head -8; route -n get -inet6 " + p[:len(p)-3] + "1; netstat -rn -f inet6 | grep " + n + "; route -n delete -inet6 -net " + p + " -interface " + n)
		}
		sh("ifconfig " + n)
		try("2001:db8::/32")
		sh("ifconfig " + n + " inet6 fd53:6e61:6b65::9 prefixlen 128 alias; ifconfig " + n)
		try("2001:db8::/32")
		sh("ifconfig " + n + " inet6 fd53:6e61:6b65::9 -alias")
		try("2001:db8::/32")
		sh("route -n add -inet6 -net 2001:db8::/32 ::1 -blackhole; route -n get -inet6 2001:db8::1; ping6 -c1 2001:db8::1; route -n delete -inet6 -net 2001:db8::/32 ::1")
		sh("route -n add -inet6 -net 2001:db8::/32 ::1 -reject; route -n get -inet6 2001:db8::1; ping6 -c1 2001:db8::1; route -n delete -inet6 -net 2001:db8::/32 ::1")
		d.Close()
	}
}
