package cobra

import (
	"bufio"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	"github.com/irisariuan/snakey-protocol/snakey/passthru"
	"github.com/irisariuan/snakey-protocol/snakey/shape"
	"github.com/irisariuan/snakey-protocol/snakey/tunnel"
)

// Timers.
const (
	// KeepaliveAfter is how long a lane stays silent before it sends an
	// empty frame, so NAT mappings stay open and the peer can tell the
	// lane is alive.
	KeepaliveAfter = 10 * time.Second
	// LaneDeadAfter is how long a lane may stay silent before its side
	// closes it. Both sides send a keepalive every KeepaliveAfter.
	LaneDeadAfter = 25 * time.Second
	// IdleAfter is how long a server keeps a session with no lane.
	IdleAfter = 60 * time.Second
	// FreshFor bounds how far a message 1's timestamp may be from the
	// server's clock for its IP packet to be passed on.
	FreshFor = time.Minute
	// handshakeTimeout bounds the wait for a handshake message or a
	// join token on a new connection.
	handshakeTimeout = 10 * time.Second
)

// Queues.
const (
	// laneQueue is how many packets wait for one lane's writer. A full
	// queue drops new packets, as a full router queue would: the senders
	// inside the tunnel see the loss and slow down, instead of their
	// packets waiting behind seconds of others.
	laneQueue = 256
	// inQueue is how many received packets wait for the session's
	// reader. A full queue makes the lanes wait (TCP pushes back).
	inQueue = 1024
	// writeBatch bounds the frames joined into one write.
	writeBatch = 64
	// readBuffer is the size of a lane's read buffer.
	readBuffer = 256 << 10
	// notSentLowat caps the bytes the kernel holds unsent on a lane
	// (TCP_NOTSENT_LOWAT, where the system has it), so a slow lane's
	// queue stays in laneQueue, where it can drop, rather than in the
	// kernel, where it only adds delay.
	notSentLowat = 128 << 10
)

// lane is one TCP connection of a session.
type lane struct {
	idx  int
	gen  uint32
	conn net.Conn
	seal *sealer
	open *opener

	up       atomic.Bool
	lastSend atomic.Int64
	lastRecv atomic.Int64
	out      chan frame
	done     chan struct{}
	once     sync.Once
}

// frame is a payload waiting for a lane's writer. split > 0 marks a
// passthrough frame: only its first split bytes get encrypted.
type frame struct {
	bp    *[]byte
	split int
}

func newLane(idx int, gen uint32, conn net.Conn, s *sealer, o *opener) *lane {
	now := time.Now().UnixNano()
	l := &lane{idx: idx, gen: gen, conn: conn, seal: s, open: o,
		out: make(chan frame, laneQueue), done: make(chan struct{})}
	l.lastSend.Store(now)
	l.lastRecv.Store(now)
	return l
}

func (l *lane) close() {
	l.once.Do(func() {
		close(l.done)
		l.conn.Close()
	})
}

// enqueue hands a plaintext payload to the lane's writer. It never
// blocks: a full queue drops the payload.
func (l *lane) enqueue(bp *[]byte) bool { return l.enqueueSplit(bp, 0) }

func (l *lane) enqueueSplit(bp *[]byte, split int) bool {
	select {
	case l.out <- frame{bp, split}:
		return true
	default:
		bufs.Put(bp)
		return false
	}
}

// writeLoop seals queued payloads and writes them, as many frames per
// write as are waiting.
func (l *lane) writeLoop() {
	buf := make([]byte, 0, writeBatch*(1500+FrameOverhead))
	for {
		var f frame
		select {
		case f = <-l.out:
		case <-l.done:
			return
		}
		buf = l.seal.sealSplit(buf[:0], *f.bp, f.split)
		bufs.Put(f.bp)
	more:
		for n := 1; n < writeBatch; n++ {
			select {
			case f = <-l.out:
				buf = l.seal.sealSplit(buf, *f.bp, f.split)
				bufs.Put(f.bp)
			default:
				break more
			}
		}
		if _, err := l.conn.Write(buf); err != nil {
			l.close()
			return
		}
		l.lastSend.Store(time.Now().UnixNano())
	}
}

// core is what client and server sessions share: the lanes, the queue of
// received packets and the shaping of the first packets.
type core struct {
	lanes  []atomic.Pointer[lane]
	in     chan *[]byte
	done   chan struct{}
	once   sync.Once
	shape  shape.Policy
	cls    *passthru.Classifier // nil unless passthrough is on
	mtu    int
	sent   atomic.Uint64
	drops  atomic.Uint64
	passed atomic.Uint64 // packets sent with passthrough
	params tunnel.Live
	under  netip.Addr
	peer   string
	// laneDown is called when a lane ends, unless the session is closed.
	laneDown func(l *lane)
	// onBye is called when the peer says goodbye.
	onBye func()
	// onControl, if set, is called with any other control message.
	onControl func(pt []byte)
	// err is why the session ended, if it ended itself (fail). A
	// pointer, not an atomic.Value, which panics when reasons of
	// different concrete types meet.
	err atomic.Pointer[error]
}

// fail ends the session with err, which reads then return.
func (c *core) fail(err error) {
	c.err.CompareAndSwap(nil, &err)
	c.shutdown()
}

// ended is the error reads and writes return once the session is over:
// the reason it failed (such as tunnel.ErrParamsChanged), or ErrClosed.
func (c *core) ended() error {
	if err := c.err.Load(); err != nil {
		return *err
	}
	return tunnel.ErrClosed
}

func newCore(n int, sh shape.Policy, mtu int) *core {
	if mtu <= 0 {
		mtu = tunnel.DefaultMTU
	}
	return &core{
		lanes: make([]atomic.Pointer[lane], n),
		in:    make(chan *[]byte, inQueue),
		done:  make(chan struct{}),
		shape: sh,
		mtu:   mtu,
	}
}

func (c *core) closed() bool {
	select {
	case <-c.done:
		return true
	default:
		return false
	}
}

// install makes l lane number l.idx, closing the lane it replaces, and
// starts its loops.
func (c *core) install(l *lane) {
	if old := c.lanes[l.idx].Swap(l); old != nil {
		old.close()
	}
	go l.writeLoop()
	go c.readLoop(l)
	if c.closed() {
		l.close()
	}
}

// readLoop reads frames from a lane until it fails.
func (c *core) readLoop(l *lane) {
	defer func() {
		l.close()
		c.lanes[l.idx].CompareAndSwap(l, nil)
		if !c.closed() && c.laneDown != nil {
			c.laneDown(l)
		}
	}()
	br := bufio.NewReaderSize(l.conn, readBuffer)
	for {
		bp := bufs.Get().(*[]byte)
		pt, err := l.open.readFrame(br, (*bp)[:0])
		if err != nil {
			bufs.Put(bp)
			return
		}
		l.lastRecv.Store(time.Now().UnixNano())
		l.up.Store(true)
		switch {
		case len(pt) == 0: // keepalive
			bufs.Put(bp)
		case isControl(pt):
			if c.onBye != nil && len(pt) == 1 {
				bufs.Put(bp)
				c.onBye()
				return
			}
			if c.onControl != nil {
				c.onControl(pt)
			}
			bufs.Put(bp)
		default:
			n := ipLen(pt)
			if n == 0 {
				bufs.Put(bp)
				continue
			}
			*bp = pt[:n]
			select {
			case c.in <- bp:
			case <-c.done:
				bufs.Put(bp)
				return
			case <-l.done:
				bufs.Put(bp)
				return
			}
		}
	}
}

// pick returns the lane for a packet: the flow's own lane if it is up,
// else the next one that is.
func (c *core) pick(pkt []byte) *lane {
	n := len(c.lanes)
	i := int(flowHash(pkt) % uint32(n))
	for k := 0; k < n; k++ {
		if l := c.lanes[(i+k)%n].Load(); l != nil && l.up.Load() {
			return l
		}
	}
	return nil
}

// anyUp reports whether some lane is up.
func (c *core) anyUp() bool {
	for i := range c.lanes {
		if l := c.lanes[i].Load(); l != nil && l.up.Load() {
			return true
		}
	}
	return false
}

// send queues one IP packet on its lane. A packet that finds no lane, or
// a full queue, is dropped, as on any congested link.
func (c *core) send(b []byte) error {
	if c.closed() {
		return c.ended()
	}
	l := c.pick(b)
	if l == nil {
		c.drops.Add(1)
		return nil
	}
	bp := bufs.Get().(*[]byte)
	p := append((*bp)[:0], b...)
	split := 0
	if seq := c.sent.Add(1) - 1; c.shape.Active(seq) {
		p = append(p, make([]byte, c.shape.PadLen(len(p), c.mtu))...)
	} else if c.cls != nil {
		split = c.cls.Split(p)
	}
	*bp = p
	if split > 0 {
		c.passed.Add(1)
	}
	if !l.enqueueSplit(bp, split) {
		c.drops.Add(1)
	}
	return nil
}

// keepalives sends an empty frame on each lane that has been quiet for
// KeepaliveAfter and closes lanes that have heard nothing for
// LaneDeadAfter. Once one lane is due, those quiet for half that long send
// theirs too: a phone's radio then wakes once for all of them.
func (c *core) keepalives(now time.Time) {
	quiet := KeepaliveAfter
	for i := range c.lanes {
		if l := c.lanes[i].Load(); l != nil && l.up.Load() && now.Sub(time.Unix(0, l.lastSend.Load())) > KeepaliveAfter {
			quiet = KeepaliveAfter / 2
			break
		}
	}
	for i := range c.lanes {
		l := c.lanes[i].Load()
		if l == nil || !l.up.Load() {
			continue
		}
		if now.Sub(time.Unix(0, l.lastRecv.Load())) > LaneDeadAfter {
			l.close()
			continue
		}
		if now.Sub(time.Unix(0, l.lastSend.Load())) > quiet {
			bp := bufs.Get().(*[]byte)
			*bp = (*bp)[:0]
			l.enqueue(bp)
		}
	}
}

// control queues a control message on every lane that is up (TCP keeps
// it, but a lane can end before it is sent; the receiver ignores
// copies). It reports whether any lane took it.
func (c *core) control(msg []byte) bool {
	sent := false
	for i := range c.lanes {
		if l := c.lanes[i].Load(); l != nil && l.up.Load() {
			bp := bufs.Get().(*[]byte)
			*bp = append((*bp)[:0], msg...)
			sent = l.enqueue(bp) || sent
		}
	}
	return sent
}

// goodbye queues a goodbye on every lane and gives the writers a moment
// to send it.
func (c *core) goodbye() {
	sent := false
	for i := range c.lanes {
		if l := c.lanes[i].Load(); l != nil && l.up.Load() {
			bp := bufs.Get().(*[]byte)
			*bp = append((*bp)[:0], byePacket...)
			sent = l.enqueue(bp) || sent
		}
	}
	if sent {
		time.Sleep(50 * time.Millisecond)
	}
}

func (c *core) shutdown() {
	c.once.Do(func() {
		close(c.done)
		for i := range c.lanes {
			if l := c.lanes[i].Load(); l != nil {
				l.close()
			}
		}
	})
}

// Session methods both sides share.

func (c *core) ReadPacket(b []byte) (int, error) {
	select {
	case bp := <-c.in:
		n := copy(b, *bp)
		bufs.Put(bp)
		return n, nil
	case <-c.done:
		return 0, c.ended()
	}
}

// ReadPackets reads at least one packet and whatever else is waiting.
func (c *core) ReadPackets(b [][]byte, sizes []int) (int, error) {
	select {
	case bp := <-c.in:
		sizes[0] = copy(b[0], *bp)
		bufs.Put(bp)
	case <-c.done:
		return 0, c.ended()
	}
	k := 1
	for k < len(b) {
		select {
		case bp := <-c.in:
			sizes[k] = copy(b[k], *bp)
			bufs.Put(bp)
			k++
		default:
			return k, nil
		}
	}
	return k, nil
}

func (c *core) WritePacket(b []byte) ([]byte, error) { return nil, c.send(b) }

// WritePackets queues the packets, each on its flow's lane.
func (c *core) WritePackets(pkts [][]byte) error {
	for _, p := range pkts {
		if err := c.send(p); err != nil {
			return err
		}
	}
	return nil
}

func (c *core) Params() tunnel.Params { return c.params.Load() }
func (c *core) Transport() string     { return "cobra" }
func (c *core) Peer() string          { return c.peer }
func (c *core) Underlay() netip.Addr  { return c.under }

// Dropped counts packets dropped because no lane was up or a lane's
// queue was full.
func (c *core) Dropped() uint64 { return c.drops.Load() }

// Passed counts packets sent with passthrough (headers encrypted only).
func (c *core) Passed() uint64 { return c.passed.Load() }

// LanesUp counts the lanes that carry traffic now.
func (c *core) LanesUp() int {
	n := 0
	for i := range c.lanes {
		if l := c.lanes[i].Load(); l != nil && l.up.Load() {
			n++
		}
	}
	return n
}
