package mamba

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"runtime"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"golang.org/x/net/ipv4"
	"golang.org/x/net/ipv6"
)

// Batched UDP. On Linux one system call moves up to batchSize datagrams
// (recvmmsg and sendmmsg, through golang.org/x/net). With offload on, the
// kernel also joins equal-sized datagrams to one peer into one large send
// (UDP_SEGMENT, "GSO") and hands over runs of datagrams from one peer as
// one large read (UDP_GRO), so a whole batch costs about one trip through
// the network stack. Elsewhere the same calls move one datagram each.
//
// The offload handling follows wireguard-go's conn package (MIT,
// golang.zx2c4.com/wireguard/conn: bind_std.go, gso_linux.go).

const (
	batchSize    = 128
	socketBuffer = 7 << 20
	// groMsgs is how many large reads one batch makes when the kernel
	// joins datagrams (each read holds up to 64 of them).
	groMsgs = 4
	// maxSegments is the kernel's limit of datagrams in one GSO send.
	maxSegments = 64
	// bigBuf is the size of a buffer that holds a joined send or read.
	bigBuf = 65535
)

// plainSockets makes every socket use plainRW, as on systems without
// batches. Tests set it.
var plainSockets = false

// wrapSocket, when set, stands between every new socket and the system's
// calls. Tests set it.
var wrapSocket func(batchRW) batchRW

// plainRW moves one datagram per call with the standard library's own
// calls, which work everywhere.
type plainRW struct{ c *net.UDPConn }

func (p plainRW) ReadBatch(ms []ipv4.Message, _ int) (int, error) {
	if len(ms[0].OOB) > 0 {
		// Control messages wanted (the destination address).
		n, oobn, flags, from, err := p.c.ReadMsgUDPAddrPort(ms[0].Buffers[0], ms[0].OOB)
		if err != nil {
			return 0, err
		}
		ms[0].N, ms[0].NN, ms[0].Flags = n, oobn, flags
		ms[0].Addr = net.UDPAddrFromAddrPort(from)
		return 1, nil
	}
	n, from, err := p.c.ReadFromUDPAddrPort(ms[0].Buffers[0])
	if err != nil {
		return 0, err
	}
	ms[0].N, ms[0].NN, ms[0].Flags = n, 0, 0
	ms[0].Addr = net.UDPAddrFromAddrPort(from)
	return 1, nil
}

func (p plainRW) WriteBatch(ms []ipv4.Message, _ int) (int, error) {
	for i := range ms {
		var err error
		if ms[i].Addr == nil {
			_, err = p.c.Write(ms[i].Buffers[0])
		} else if ua, ok := ms[i].Addr.(*net.UDPAddr); ok && len(ms[i].OOB) > 0 {
			_, _, err = p.c.WriteMsgUDP(ms[i].Buffers[0], ms[i].OOB, ua)
		} else {
			_, err = p.c.WriteTo(ms[i].Buffers[0], ms[i].Addr)
		}
		if err != nil {
			return i, err
		}
	}
	return len(ms), nil
}

type batchRW interface {
	ReadBatch(ms []ipv4.Message, flags int) (int, error)
	WriteBatch(ms []ipv4.Message, flags int) (int, error)
}

// udpSock is one UDP socket with batched reads and writes. Reads happen on
// one goroutine only; writes may come from any.
type udpSock struct {
	conn      *net.UDPConn
	rw        batchRW
	connected bool
	// sticky: read() reports each datagram's destination address and
	// write() can name the source (see sticky.go).
	sticky bool
	txOff  atomic.Bool // GSO in use
	rxOff  bool        // GRO in use

	// Read state, owned by the reading goroutine.
	rmsgs []ipv4.Message
	pkts  [][]byte
	from  []netip.AddrPort
	dst   []local

	wmu   sync.Mutex
	wpool sync.Pool // *writeState

	// refused counts the sends that the system refused because its
	// send queue was full (see queueFull). The full fields follow a run
	// of them: see refusedOne.
	refused  atomic.Uint64
	full     atomic.Bool   // a run of refused sends is open
	fullMu   sync.Mutex    // guards the three below, and full going up or down
	fullFrom time.Duration // when the run's first send was refused
	fullLast time.Duration // when its latest was
	fullFor  time.Duration // queueFullFor when the socket was made
	// clock gives the time since sockStart. Tests replace it.
	clock func() time.Duration
}

// queueFullFor is how long a socket goes on while the system takes no
// datagram at all. A full queue for a moment is congestion; one that
// stays full means the interface has stopped sending, and then the
// error must reach the session, so that a client dials again instead
// of holding a session that cannot send. Tests shorten it; each socket
// copies it when it is made.
var queueFullFor = 3 * time.Second

// sockStart is the time that a udpSock's clock counts from.
var sockStart = time.Now()

// sentSome notes that the system took a datagram: whatever run of
// refused sends there was is over.
func (s *udpSock) sentSome() {
	if s.full.Load() {
		s.fullMu.Lock()
		s.full.Store(false)
		s.fullMu.Unlock()
	}
}

// refusedOne notes a send that the system had no room for, and reports
// whether its queue has stayed full for too long: refused sends for
// longer than fullFor, never more than fullFor apart, and not one
// datagram taken meanwhile. A refused send after a longer quiet time
// starts a new run, because nothing says that the queue stayed full
// while nothing was sent: two refused keepalives ten seconds apart are
// not a queue that was full for ten seconds.
//
// Writers on other goroutines note their own sends a moment after the
// system call, so a datagram that got out just now may not have ended
// the run yet. That can only matter to a run that is already about
// fullFor old.
func (s *udpSock) refusedOne() (tooLong bool) {
	s.fullMu.Lock()
	defer s.fullMu.Unlock()
	now := s.clock()
	if !s.full.Load() || now-s.fullLast > s.fullFor {
		s.fullFrom = now
		s.full.Store(true)
	}
	s.fullLast = now
	return now-s.fullFrom > s.fullFor
}

type writeState struct {
	msgs []ipv4.Message
	big  [][]byte
	held []int // how many datagrams each message of a joined send holds
}

// newSock wraps conn. offload asks for GSO and GRO; it is used only where
// the kernel supports it.
func newSock(conn *net.UDPConn, connected, offload bool) *udpSock {
	s := &udpSock{conn: conn, connected: connected, fullFor: queueFullFor}
	s.clock = func() time.Duration { return time.Since(sockStart) }
	// Room for whole bursts, as wireguard-go asks for (7 MiB). Without
	// it a batch of 128 datagrams can overflow the default receive
	// buffer before the reader gets to it.
	conn.SetReadBuffer(socketBuffer)
	conn.SetWriteBuffer(socketBuffer)
	forceBuffers(conn)
	batched := (runtime.GOOS == "linux" || runtime.GOOS == "android") && !plainSockets
	if !batched {
		// x/net reads and writes through recvmsg/sendmsg, which it does
		// not implement on Windows, and batches only on Linux anyway.
		s.rw = plainRW{conn}
		offload = false
	} else if la, ok := conn.LocalAddr().(*net.UDPAddr); ok && la.IP.To4() == nil && !la.IP.IsUnspecified() {
		s.rw = ipv6.NewPacketConn(conn)
	} else if ok && la.IP.IsUnspecified() && len(la.IP) == net.IPv6len && la.IP.To4() == nil {
		s.rw = ipv6.NewPacketConn(conn)
	} else {
		s.rw = ipv4.NewPacketConn(conn)
	}
	if wrapSocket != nil {
		s.rw = wrapSocket(s.rw)
	}
	if offload {
		tx, rx := enableOffload(conn)
		s.txOff.Store(tx)
		s.rxOff = rx
	}
	n, size := batchSize, bufSize
	if s.rxOff {
		n, size = groMsgs, bigBuf
	}
	if !batched {
		n = 1
	}
	s.rmsgs = make([]ipv4.Message, n)
	for i := range s.rmsgs {
		s.rmsgs[i].Buffers = [][]byte{make([]byte, size)}
		s.rmsgs[i].OOB = make([]byte, oobSize)
	}
	s.pkts = make([][]byte, 0, max(n*maxSegments, batchSize))
	s.from = make([]netip.AddrPort, 0, cap(s.pkts))
	s.dst = make([]local, 0, cap(s.pkts))
	s.wpool.New = func() any {
		ws := &writeState{msgs: make([]ipv4.Message, batchSize)}
		for i := range ws.msgs {
			ws.msgs[i].Buffers = make([][]byte, 1)
			ws.msgs[i].OOB = make([]byte, 0, oobSize)
		}
		return ws
	}
	return s
}

// stick turns on sticky source addresses, where the system has them. Call
// it before the first read.
func (s *udpSock) stick() {
	if !s.connected && enableSticky(s.conn) {
		s.sticky = true
	}
}

// offloading reports whether GSO and GRO are in use.
func (s *udpSock) offloading() (tx, rx bool) { return s.txOff.Load(), s.rxOff }

// read waits for datagrams and returns them, each with its sender and, on
// a sticky socket, the local address it was sent to. The slices are valid
// until the next read.
func (s *udpSock) read() ([][]byte, []netip.AddrPort, []local, error) {
	for i := range s.rmsgs {
		s.rmsgs[i].OOB = s.rmsgs[i].OOB[:cap(s.rmsgs[i].OOB)]
		s.rmsgs[i].N, s.rmsgs[i].NN = 0, 0
	}
	n, err := s.rw.ReadBatch(s.rmsgs, 0)
	if err != nil {
		return nil, nil, nil, err
	}
	s.pkts, s.from, s.dst = s.pkts[:0], s.from[:0], s.dst[:0]
	for i := range n {
		m := &s.rmsgs[i]
		var from netip.AddrPort
		if ua, ok := m.Addr.(*net.UDPAddr); ok {
			from = ua.AddrPort()
			from = netip.AddrPortFrom(from.Addr().Unmap(), from.Port())
		}
		data := m.Buffers[0][:m.N]
		var dst local
		if s.sticky {
			dst = localFrom(m.OOB[:m.NN])
		}
		seg := 0
		if s.rxOff {
			seg = groSize(m.OOB[:m.NN])
		}
		if seg <= 0 || seg >= len(data) {
			s.pkts = append(s.pkts, data)
			s.from = append(s.from, from)
			s.dst = append(s.dst, dst)
			continue
		}
		for len(data) > 0 {
			k := min(seg, len(data))
			s.pkts = append(s.pkts, data[:k])
			s.from = append(s.from, from)
			s.dst = append(s.dst, dst)
			data = data[k:]
		}
	}
	return s.pkts, s.from, s.dst, nil
}

// write sends datagrams to one peer, in order. On a connected socket to
// is ignored. src, if set, is the source address to send from.
func (s *udpSock) write(pkts [][]byte, to netip.AddrPort, src local) error {
	if len(pkts) == 0 {
		return nil
	}
	var addr net.Addr
	if !s.connected {
		addr = net.UDPAddrFromAddrPort(to)
	}
	ws := s.wpool.Get().(*writeState)
	defer s.wpool.Put(ws)
	for len(pkts) > 0 {
		var n, used int
		joined := s.txOff.Load()
		if joined {
			n, used = s.coalesce(ws, pkts, addr, src)
		} else {
			n = min(len(pkts), len(ws.msgs))
			for i := range n {
				m := &ws.msgs[i]
				m.Buffers[0], m.OOB, m.Addr = pkts[i], appendSource(m.OOB[:0], src), addr
			}
			used = n
		}
		sent, err := s.send(ws.msgs[:n])
		if sent > 0 {
			s.sentSome()
		}
		if err != nil && joined && gsoRefused(err) {
			// The interface cannot segment (no checksum offload):
			// send these and the rest one datagram each.
			s.txOff.Store(false)
			continue
		}
		if err != nil && sent < n && queueFull(err) {
			// The system took the first sent messages and had no room
			// for the next. That one is lost, as a packet is on any
			// congested link, and the ones after it are tried: an
			// error here would end the whole session over a moment of
			// congestion on the device's own interface.
			refused := s.refused.Add(1)
			if s.refusedOne() {
				return fmt.Errorf("mamba: the system has taken no datagram for %v (%d refused so far): %w",
					s.fullFor, refused, err)
			}
			skip := sent + 1
			if joined {
				skip = 0
				for _, k := range ws.held[:sent+1] {
					skip += k
				}
			}
			pkts = pkts[skip:]
			continue
		}
		if err != nil {
			return err
		}
		pkts = pkts[used:]
	}
	return nil
}

// send writes msgs in order. With an error it reports how many of them
// the system took before the one it refused.
func (s *udpSock) send(msgs []ipv4.Message) (sent int, err error) {
	for sent < len(msgs) {
		n, err := s.rw.WriteBatch(msgs[sent:], 0)
		if n > 0 { // x/net reports -1 with an error
			sent += n
		}
		if err != nil {
			return sent, err
		}
		if n == 0 {
			return sent, errors.New("mamba: nothing sent")
		}
	}
	return sent, nil
}

// queueFull reports the error of a send that found no room in the
// system's send queue: ENOBUFS, and WSAENOBUFS on Windows. macOS and
// the BSDs give it whenever the interface's output queue is full
// ("may be caused by transient congestion", send(2)); Linux drops such
// a datagram without an error (udp_send_skb) and gives ENOBUFS only
// when it is out of memory for the send.
func queueFull(err error) bool {
	if errors.Is(err, syscall.ENOBUFS) {
		return true
	}
	for _, e := range platformQueueFull {
		if errors.Is(err, e) {
			return true
		}
	}
	return false
}

// coalesce packs runs of datagrams into GSO sends: each message carries
// datagrams of one size, the last one may be shorter. It returns how many
// messages it filled and how many datagrams they hold.
func (s *udpSock) coalesce(ws *writeState, pkts [][]byte, addr net.Addr, src local) (msgs, used int) {
	for used < len(pkts) && msgs < len(ws.msgs) {
		if len(ws.big) <= msgs {
			ws.big = append(ws.big, make([]byte, 0, bigBuf))
		}
		buf := ws.big[msgs][:0]
		seg := len(pkts[used])
		cnt := 0
		for used < len(pkts) && cnt < maxSegments {
			p := pkts[used]
			if len(p) > seg || len(buf)+len(p) > bigBuf-48 {
				break
			}
			buf = append(buf, p...)
			used++
			cnt++
			if len(p) < seg {
				break // a shorter datagram ends the run
			}
		}
		m := &ws.msgs[msgs]
		m.Buffers[0], m.OOB, m.Addr = buf, appendSource(m.OOB[:0], src), addr
		if cnt > 1 {
			m.OOB = setGSO(m.OOB, uint16(seg))
		}
		ws.big[msgs] = buf
		ws.held = append(ws.held[:msgs], cnt)
		msgs++
	}
	return msgs, used
}

// parallel runs f(i) for every i below n, spread over the CPU cores in
// contiguous chunks. Each f(i) touches only slot i, so the order of the
// results is the order of i. Small batches stay on the calling goroutine.
func parallel(n int, f func(i int)) {
	const perWorker = 16
	w := min(runtime.GOMAXPROCS(0), n/perWorker)
	if w <= 1 {
		for i := range n {
			f(i)
		}
		return
	}
	var wg sync.WaitGroup
	chunk := (n + w - 1) / w
	for start := chunk; start < n; start += chunk {
		end := min(start+chunk, n)
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := start; i < end; i++ {
				f(i)
			}
		}()
	}
	for i := range min(chunk, n) {
		f(i)
	}
	wg.Wait()
}
