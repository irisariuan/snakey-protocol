// Command linkemu is a network link emulator for benchmarks on machines
// whose kernel has no netem. It creates two TUN interfaces, moves each into
// a network namespace, and carries IP packets between them with a fixed
// one-way delay, random loss and a bandwidth limit with a drop-tail queue.
// Everything above the IP layer (UDP, TCP, QUIC, WireGuard, OpenVPN) sees
// it as an ordinary link.
//
//	linkemu -ns-a srv -addr-a 172.31.0.1/24 -ns-b cli -addr-b 172.31.0.2/24 \
//	        -delay 25ms -loss 0.01 -rate 50
package main

import (
	"flag"
	"fmt"
	"log"
	"math/rand/v2"
	"os"
	"os/exec"
	"os/signal"
	"syscall"
	"time"

	wgtun "golang.zx2c4.com/wireguard/tun"
)

const offset = 16

type pkt struct {
	data []byte
	at   time.Time
}

type link struct {
	delay  time.Duration
	loss   float64
	rate   float64 // bits per second, 0 = unlimited
	queue  int     // bytes the bottleneck queue holds
	queued int
	next   time.Time // when the bottleneck is free again
	out    chan pkt
	drops  int
	sent   int
}

func run(args ...string) {
	if out, err := exec.Command(args[0], args[1:]...).CombinedOutput(); err != nil {
		log.Fatalf("%v: %v: %s", args, err, out)
	}
}

func open(name, ns, addr string, mtu int) wgtun.Device {
	dev, err := wgtun.CreateTUN(name, mtu)
	if err != nil {
		log.Fatal(err)
	}
	// A TUN interface can move to another namespace; this process keeps
	// its file descriptor and goes on reading and writing it.
	run("ip", "link", "set", name, "netns", ns)
	run("ip", "-n", ns, "addr", "add", addr, "dev", name)
	run("ip", "-n", ns, "link", "set", name, "mtu", fmt.Sprint(mtu), "up")
	return dev
}

// forward reads packets from src and hands them to the link.
func (l *link) forward(src wgtun.Device) {
	n := src.BatchSize()
	bufs := make([][]byte, n)
	sizes := make([]int, n)
	for i := range bufs {
		bufs[i] = make([]byte, offset+65536)
	}
	for {
		k, err := src.Read(bufs, sizes, offset)
		if err != nil {
			log.Fatal(err)
		}
		now := time.Now()
		for i := 0; i < k; i++ {
			size := sizes[i]
			if l.loss > 0 && rand.Float64() < l.loss {
				l.drops++
				continue
			}
			depart := now
			if l.rate > 0 {
				if l.next.After(now) {
					depart = l.next
				}
				// Drop-tail: the bytes still waiting for the
				// bottleneck must fit in the queue.
				waiting := int(l.rate / 8 * depart.Sub(now).Seconds())
				if waiting+size > l.queue {
					l.drops++
					continue
				}
				depart = depart.Add(time.Duration(float64(size*8) / l.rate * float64(time.Second)))
				l.next = depart
			}
			p := make([]byte, offset+size)
			copy(p[offset:], bufs[i][offset:offset+size])
			l.sent++
			l.out <- pkt{data: p, at: depart.Add(l.delay)}
		}
	}
}

// deliver writes packets to dst when they are due. Arrival times never go
// backwards (constant delay after a FIFO bottleneck), so a FIFO suffices.
func (l *link) deliver(dst wgtun.Device) {
	for p := range l.out {
		if d := time.Until(p.at); d > 0 {
			time.Sleep(d)
		}
		if _, err := dst.Write([][]byte{p.data}, offset); err != nil {
			log.Fatal(err)
		}
	}
}

func main() {
	nsA := flag.String("ns-a", "", "namespace of side A")
	nsB := flag.String("ns-b", "", "namespace of side B")
	addrA := flag.String("addr-a", "172.31.0.1/24", "address of side A")
	addrB := flag.String("addr-b", "172.31.0.2/24", "address of side B")
	delay := flag.Duration("delay", 0, "one-way delay (the round trip is twice this)")
	loss := flag.Float64("loss", 0, "packet loss probability per direction, 0..1")
	rate := flag.Float64("rate", 0, "bandwidth per direction in Mbit/s, 0 = unlimited")
	mtu := flag.Int("mtu", 1500, "link MTU")
	flag.Parse()
	if *nsA == "" || *nsB == "" {
		log.Fatal("need -ns-a and -ns-b")
	}
	a := open("emu-a", *nsA, *addrA, *mtu)
	b := open("emu-b", *nsB, *addrB, *mtu)
	mk := func() *link {
		l := &link{delay: *delay, loss: *loss, rate: *rate * 1e6, out: make(chan pkt, 1<<16)}
		// Queue of one bandwidth-delay product, at least 64 KiB: a
		// common rule of thumb for a bottleneck buffer.
		l.queue = max(64<<10, int(l.rate/8*(2*delay.Seconds())))
		return l
	}
	ab, ba := mk(), mk()
	go ab.forward(a)
	go ab.deliver(b)
	go ba.forward(b)
	go ba.deliver(a)
	fmt.Println("ready")
	sig := make(chan os.Signal, 1)
	signal.Notify(sig, syscall.SIGTERM, os.Interrupt)
	<-sig
	fmt.Fprintf(os.Stderr, "a->b sent %d dropped %d, b->a sent %d dropped %d\n", ab.sent, ab.drops, ba.sent, ba.drops)
}
