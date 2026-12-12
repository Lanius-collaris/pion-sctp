package main

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"flag"
	"fmt"
	"github.com/pion/logging"
	"github.com/pion/sctp"
	"github.com/pion/sctp/cc_alg"
	"hash"
	//"io"
	"math"
	"net"
	"sync"
	"time"
)

var obKey = [32]byte{
	0x92, 0x70, 0xf4, 0x99, 0x12, 0xb7, 0x2f, 0x0c,
	0xf4, 0xa5, 0x3f, 0xae, 0x54, 0x2b, 0x96, 0xe9,
	0x68, 0x05, 0x8b, 0xd6, 0xf8, 0xbc, 0x86, 0x3e,
	0x4f, 0xc4, 0x36, 0x92, 0x54, 0xe6, 0x3c, 0x2c,
}

func mask(h hash.Hash, b []byte) {
	if h != nil && len(b) > 16 {
		t1 := h.Sum(b[16:])
		for i, v := range t1[:16] {
			b[i] ^= v
		}
	}
}
func p(e error) {
	if e != nil {
		panic(e)
	}
}
func canSend(rate uint64, start time.Time, now time.Time, sent uint64, willSend uint64) (bool, time.Time) {
	total := sent + willSend
	sinceStartUs := max(uint64(now.Sub(start).Microseconds()), 1)
	rate2 := total * 1000 / sinceStartUs
	if rate2 <= rate {
		return true, time.Time{}
	} else {
		duration := time.Duration(total*1000/rate) * time.Microsecond
		return false, start.Add(duration)
	}
}
func FRCCParam1(contractQDel time.Duration, pacingQuantum uint32) cc_alg.FRCCParam {
	p := cc_alg.FRCCDefaultParam()
	p.UBFlowCount = 2
	p.ContractMinQDel = contractQDel
	p.UBRTTErr = contractQDel
	p.PacingQuantum = pacingQuantum
	return p
}
func commonSCTPConfig(conn net.Conn) sctp.Config {
	config := sctp.Config{
		NetConn:              conn,
		MaxMessageSize:       128 * 1024,
		MaxReceiveBufferSize: 16 * 1024 * 1024,
		LoggerFactory:        logging.NewDefaultLoggerFactory(),
		BlockWrite:           true,
	}
	return config
}

// Reference: https://github.com/pion/sctp/blob/master/association_test.go
// Since UDP is connectionless, as a server, it doesn't know how to reply
// simply using the `Write` method. So, to make it work, `disconnectedPacketConn`
// will infer the last packet that it reads as the reply address for `Write`

type disconnectedPacketConn struct { // nolint: unused
	mu    sync.RWMutex
	rAddr net.Addr
	pConn net.PacketConn
	ob    hash.Hash
}

// Read.
func (c *disconnectedPacketConn) Read(p []byte) (int, error) { //nolint:unused
	i, rAddr, err := c.pConn.ReadFrom(p)
	if err != nil {
		return 0, err
	}

	c.mu.Lock()
	c.rAddr = rAddr
	mask(c.ob, p[:i])
	c.mu.Unlock()

	return i, err
}

// Write writes len(p) bytes from p to the DTLS connection.
func (c *disconnectedPacketConn) Write(p []byte) (n int, err error) { //nolint:unused
	p2 := make([]byte, len(p))
	copy(p2[:], p)

	c.mu.Lock()
	mask(c.ob, p2[:])
	c.mu.Unlock()

	return c.pConn.WriteTo(p2, c.RemoteAddr())
	//return c.pConn.WriteTo(p, c.RemoteAddr())
}

// Close closes the conn and releases any Read calls.
func (c *disconnectedPacketConn) Close() error { //nolint:unused
	return c.pConn.Close()
}

// LocalAddr is a stub.
func (c *disconnectedPacketConn) LocalAddr() net.Addr { //nolint:unused
	if c.pConn != nil {
		return c.pConn.LocalAddr()
	}

	return nil
}

// RemoteAddr is a stub.
func (c *disconnectedPacketConn) RemoteAddr() net.Addr { //nolint:unused
	c.mu.RLock()
	defer c.mu.RUnlock()

	return c.rAddr
}

func (c *disconnectedPacketConn) SetDeadline(t time.Time) error { //nolint:unused
	return c.pConn.SetDeadline(t)
}

func (c *disconnectedPacketConn) SetReadDeadline(t time.Time) error { //nolint:unused
	return c.pConn.SetReadDeadline(t)
}

func (c *disconnectedPacketConn) SetWriteDeadline(t time.Time) error { //nolint:unused
	return c.pConn.SetWriteDeadline(t)
}

func printRate(cc sctp.CongestionController, a *sctp.Association, stopCh chan uint8) {
	frcc, ok := cc.(*cc_alg.FRCC)
	if !ok {
		return
	}
	sent := a.BytesSent()
	ticker := time.NewTicker(time.Second)
	defer ticker.Stop()
out1:
	for {
		select {
		case <-ticker.C:
			t1 := sent
			sent = a.BytesSent()
			fmt.Printf("SlotMaxQDel %v, SlotMinRTT %v, SlotMaxRTT %v, CWND %d, current rate %v bytes/s\n", frcc.SlotMaxQDel, frcc.SlotMinRTT, frcc.SlotMaxRTT, frcc.GetWindow(), sent-t1)
		case <-stopCh:
			break out1
		}
	}
}
func startClient(addr *net.UDPAddr, upload uint64, download uint64, frccParamPtr *cc_alg.FRCCParam, sendRate uint64, noOb bool) {
	var ip1 [16]byte
	laddr := net.UDPAddr{IP: ip1[:], Port: 0}
	conn, err := net.ListenUDP("udp", &laddr)
	p(err)
	conn2 := disconnectedPacketConn{
		pConn: conn,
		rAddr: addr,
	}
	if !noOb {
		conn2.ob = hmac.New(sha256.New, obKey[:])
	}

	config := commonSCTPConfig(&conn2)
	a, err := sctp.Client(config)
	p(err)
	defer func() {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		a.Shutdown(ctx)
		a.Close()
	}()

	if frccParamPtr != nil {
		frccCfg := cc_alg.FRCCParam{}
		*(&frccCfg) = *frccParamPtr
		frcc := cc_alg.CreateFRCC(frccCfg)
		a.CC1 = &frcc
	}

	var buf [4 * 1500]byte
	binary.BigEndian.PutUint64(buf[:8], download)
	binary.BigEndian.PutUint64(buf[8:16], upload)
	s, err := a.OpenStream(0, sctp.PayloadTypeWebRTCBinary)
	p(err)
	defer s.Close()
	_, err = s.Write(buf[:16])
	p(err)

	t1 := time.Now()
	got := uint64(0)
	for got < download {
		n, err := s.Read(buf[:])
		p(err)
		got += uint64(n)
	}
	t2 := time.Now()
	fmt.Printf("download %v Mbyte/s\n", float64(got)/t2.Sub(t1).Seconds()/1000000.0)

	rand.Read(buf[:])
	unsent := upload
	stopCh := make(chan uint8, 1)
	go printRate(a.CC1, a, stopCh)
	for unsent > 0 {
		now := time.Now()
		len1 := min(len(buf), int(unsent))
		canSend, next := canSend(sendRate, t2, now, upload-unsent, uint64(len1))
		if canSend {
			n, err := s.Write(buf[:len1])
			p(err)
			unsent -= uint64(n)
		} else {
			time.Sleep(next.Sub(now))
		}
	}
	t3 := time.Now()
	stopCh <- 0
	fmt.Printf("upload %v Mbyte/s, cwnd %d\n", float64(upload)/t3.Sub(t2).Seconds()/1000000.0, a.CWND())
}
func startServer(addr *net.UDPAddr, frccParamPtr *cc_alg.FRCCParam, sendRate uint64, noOb bool) {
	fmt.Println("start server")
	conn, err := net.ListenUDP("udp", addr)
	p(err)
	conn2 := disconnectedPacketConn{
		pConn: conn,
	}
	if !noOb {
		conn2.ob = hmac.New(sha256.New, obKey[:])
	}
	config := commonSCTPConfig(&conn2)
	a, err := sctp.Server(config)
	p(err)
	defer a.Close()

	if frccParamPtr != nil {
		frccCfg := cc_alg.FRCCParam{}
		*(&frccCfg) = *frccParamPtr
		frcc := cc_alg.CreateFRCC(frccCfg)
		a.CC1 = &frcc
	}

	s, err := a.AcceptStream()
	p(err)

	var buf [4 * 1500]byte
	_, err = s.Read(buf[:16])
	p(err)
	upload := binary.BigEndian.Uint64(buf[:8])
	unsent := upload
	download := binary.BigEndian.Uint64(buf[8:16])
	rand.Read(buf[:])

	fmt.Printf("sending %d bytes\n", unsent)
	stopCh := make(chan uint8, 1)
	go printRate(a.CC1, a, stopCh)
	sendStart := time.Now()
	for unsent > 0 {
		now := time.Now()
		len1 := min(len(buf), int(unsent))
		canSend, next := canSend(sendRate, sendStart, now, upload-unsent, uint64(len1))
		if canSend {
			n, err := s.Write(buf[:len1])
			p(err)
			unsent -= uint64(n)
		} else {
			time.Sleep(next.Sub(now))
		}
	}
	stopCh <- 0
	fmt.Printf("cwnd: %d\n", a.CWND())

	for download > 0 {
		n, err := s.Read(buf[:])
		if err != nil {
			fmt.Println(err)
			break
		}
		download -= uint64(n)
	}
	fmt.Println("stop")
	time.Sleep(2 * time.Second)
}
func main() {
	isServer := flag.Bool("server-mode", false, "")
	serverAddr := flag.String("server-addr", "127.0.0.1:9899", "")
	uploadBytes := flag.Uint64("upload-byte", 0, "")
	downloadBytes := flag.Uint64("download-byte", 0, "")
	ccAlg := flag.String("cc-alg", "frcc", "")
	pacingQuantum := flag.Uint("quantum", 65536, "")
	noOb := flag.Bool("no-ob", false, "")
	sendRate := flag.Uint64("rate", math.MaxUint32, "bytes/ms")
	contractQDel := flag.Uint("contract-qdel", 10000, "microsecond")
	flag.Parse()

	addr, err := net.ResolveUDPAddr("udp", *serverAddr)
	p(err)
	frccParamPtr := (*cc_alg.FRCCParam)(nil)
	if *ccAlg == "frcc" {
		t := FRCCParam1(time.Duration(*contractQDel)*time.Microsecond, uint32(*pacingQuantum))
		frccParamPtr = &t
	}
	if *isServer {
		startServer(addr, frccParamPtr, *sendRate, *noOb)
	} else {
		startClient(addr, *uploadBytes, *downloadBytes, frccParamPtr, *sendRate, *noOb)
	}
}
