package main

// Plain WireGuard control plane — embedded userspace WG endpoint + L3
// forwarder + per-device onboarder. The clawpatrol binary IS the WG
// endpoint; no kernel module, no wg-quick, no /etc/wireguard, no
// systemd, no /etc/hosts pinning on clients.
//
// Architecture:
//   - StartWGServer boots a wireguard-go device backed by our own
//     gVisor netstack TUN (HandleLocal=false — see netTun comment).
//   - EnablePromiscuousForwarder turns the netstack into an L3 sink:
//     SYNs/datagrams to ANY destination IP land in the caller's
//     dispatcher with the original 4-tuple. Mirrors unclaw's smoltcp
//     `set_any_ip` + dynamic listener pool model.
//   - wireguardOnboarder mints a fresh keypair + allocates a /32 from
//     the configured subnet for each new device, registers the peer
//     with the live device, hands back a wg-quick conf.

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"expvar"
	"fmt"
	"log"
	"net"
	"net/netip"
	"net/url"
	"os"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/denoland/clawpatrol/internal/config"

	"golang.org/x/crypto/curve25519"
	"golang.zx2c4.com/wireguard/device"
	wgtun "golang.zx2c4.com/wireguard/tun"
	"gvisor.dev/gvisor/pkg/buffer"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/link/channel"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv4"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv6"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
	"gvisor.dev/gvisor/pkg/tcpip/transport/icmp"
	"gvisor.dev/gvisor/pkg/tcpip/transport/tcp"
	"gvisor.dev/gvisor/pkg/tcpip/transport/udp"
	"gvisor.dev/gvisor/pkg/waiter"
)

// allocateWGPeerMu serializes selection with WireGuard and database updates.
var allocateWGPeerMu sync.Mutex

// defaultWGListenPort is the UDP port the gateway binds for WG peers
// when wireguard.listen_port is unset. Also the port advertised to
// clients when neither listen_port nor an endpoint port is set.
const defaultWGListenPort = 51820

// wgBindPort resolves the UDP port the server binds for WG peers,
// honoring the configured wireguard.listen_port and falling back to
// defaultWGListenPort when unset (0).
func wgBindPort(listenPort int) int {
	if listenPort != 0 {
		return listenPort
	}
	return defaultWGListenPort
}

// netTun is our own wireguard-go tun.Device backed by a gVisor stack +
// channel.Endpoint. Can't use golang.zx2c4.com/wireguard/tun/netstack
// because it builds the stack with HandleLocal=true; combined with
// promiscuous mode that flips every inbound src into "local source"
// territory, which the IPv4 layer drops at line 893 of network/ipv4.go.
// HandleLocal=false here is the whole point.
type netTun struct {
	ep             *channel.Endpoint
	stack          *stack.Stack
	events         chan wgtun.Event
	incomingPacket chan []byte
	done           chan struct{}
	mtu            int
	closed         bool
}

// netstackQueueSize is per-direction packet capacity for the gVisor
// channel.Endpoint and the inbound buffer. 1024 packets (~1.5MB at
// MTU 1500) was tight under whole-machine bursts — a single browser
// page-load + system-service chatter overflowed the queue, packets
// dropped silently, wg-go retransmitted, throughput tanked.
// 16384 ≈ 24MB max which absorbs realistic bursts without ballooning
// resident memory.
const netstackQueueSize = 16384

func newNetTUN(addr netip.Addr, addr6 netip.Addr, mtu int) (*netTun, error) {
	s := stack.New(stack.Options{
		NetworkProtocols: []stack.NetworkProtocolFactory{
			ipv4.NewProtocol, ipv6.NewProtocol,
		},
		TransportProtocols: []stack.TransportProtocolFactory{
			tcp.NewProtocol, udp.NewProtocol,
			icmp.NewProtocol4, icmp.NewProtocol6,
		},
		HandleLocal: false,
	})
	globalStack.Store(s)
	dev := &netTun{
		ep:             channel.New(netstackQueueSize, uint32(mtu), ""),
		stack:          s,
		events:         make(chan wgtun.Event, 10),
		incomingPacket: make(chan []byte, netstackQueueSize),
		done:           make(chan struct{}),
		mtu:            mtu,
	}
	dev.ep.AddNotify(&epNotify{dev: dev})

	// TCP tuning — copied from Tailscale's gVisor netstack setup.
	// SACK improves recovery without full retransmit.
	sackOpt := tcpip.TCPSACKEnabled(true)
	dev.stack.SetTransportProtocolOption(tcp.ProtocolNumber, &sackOpt)
	// RACK has correctness bugs in gVisor (tailscale/tailscale#9707).
	rackOpt := tcpip.TCPRecovery(0)
	dev.stack.SetTransportProtocolOption(tcp.ProtocolNumber, &rackOpt)
	// CUBIC has integer overflow bugs in gVisor (google/gvisor#11632); Reno is stable.
	ccOpt := tcpip.CongestionControlOption("reno")
	dev.stack.SetTransportProtocolOption(tcp.ProtocolNumber, &ccOpt)
	// Default minRTO=200ms is too close to high-latency peer RTTs (~180ms for
	// Singapore→Chicago), causing spurious RTOs that reset cwnd to 10.
	// RFC 6298 recommends 1s; fast retransmit handles most losses before RTO fires.
	minRTOOpt := tcpip.TCPMinRTOOption(time.Second)
	dev.stack.SetTransportProtocolOption(tcp.ProtocolNumber, &minRTOOpt)
	// Larger buffers let cwnd grow on high-BDP paths without artificial stalls.
	rxBufOpt := tcpip.TCPReceiveBufferSizeRangeOption{Min: 4 << 10, Default: 1 << 20, Max: 8 << 20}
	dev.stack.SetTransportProtocolOption(tcp.ProtocolNumber, &rxBufOpt)
	txBufOpt := tcpip.TCPSendBufferSizeRangeOption{Min: 4 << 10, Default: 1 << 20, Max: 6 << 20}
	dev.stack.SetTransportProtocolOption(tcp.ProtocolNumber, &txBufOpt)
	if e := dev.stack.CreateNIC(1, dev.ep); e != nil {
		return nil, fmt.Errorf("CreateNIC: %v", e)
	}
	pa4 := tcpip.ProtocolAddress{
		Protocol:          ipv4.ProtocolNumber,
		AddressWithPrefix: tcpip.AddrFromSlice(addr.AsSlice()).WithPrefix(),
	}
	if e := dev.stack.AddProtocolAddress(1, pa4, stack.AddressProperties{}); e != nil {
		return nil, fmt.Errorf("AddProtocolAddress v4: %v", e)
	}
	if addr6.IsValid() {
		pa6 := tcpip.ProtocolAddress{
			Protocol:          ipv6.ProtocolNumber,
			AddressWithPrefix: tcpip.AddrFromSlice(addr6.AsSlice()).WithPrefix(),
		}
		if e := dev.stack.AddProtocolAddress(1, pa6, stack.AddressProperties{}); e != nil {
			return nil, fmt.Errorf("AddProtocolAddress v6: %v", e)
		}
	}
	dev.stack.AddRoute(tcpip.Route{Destination: header.IPv4EmptySubnet, NIC: 1})
	dev.stack.AddRoute(tcpip.Route{Destination: header.IPv6EmptySubnet, NIC: 1})
	dev.events <- wgtun.EventUp
	return dev, nil
}

type epNotify struct{ dev *netTun }

func (n *epNotify) WriteNotify() {
	for {
		pkt := n.dev.ep.Read()
		if pkt == nil {
			return
		}
		view := pkt.ToView()
		pkt.DecRef()
		b := view.AsSlice()
		cp := make([]byte, len(b))
		copy(cp, b)
		// Block until WireGuard drains the packet. Backpressure propagates
		// through gVisor's notification goroutine — NOT the TCP sender goroutine —
		// so per-connection send buffers don't accumulate. Dropping instead
		// collapses cwnd (5MB/s → 200KB/s on high-latency paths) because gVisor
		// fires retransmit timers on every silent drop.
		select {
		case n.dev.incomingPacket <- cp:
		case <-n.dev.done:
			return
		}
	}
}

var wgTxPackets, wgTxBytes atomic.Int64
var globalStack atomic.Pointer[stack.Stack]

func init() {
	expvar.Publish("wgTxPackets", expvar.Func(func() any { return wgTxPackets.Load() }))
	expvar.Publish("wgTxBytes", expvar.Func(func() any { return wgTxBytes.Load() }))
	expvar.Publish("tcpStats", expvar.Func(func() any {
		s := globalStack.Load()
		if s == nil {
			return nil
		}
		st := s.Stats()
		return map[string]uint64{
			"retransmits":     st.TCP.Retransmits.Value(),
			"timeouts":        st.TCP.Timeouts.Value(),
			"fastRetransmit":  st.TCP.FastRetransmit.Value(),
			"fastRecovery":    st.TCP.FastRecovery.Value(),
			"currentEstab":    st.TCP.CurrentEstablished.Value(),
			"segsSent":        st.TCP.SegmentsSent.Value(),
			"segsReceived":    st.TCP.ValidSegmentsReceived.Value(),
			"invalidSegments": st.TCP.InvalidSegmentsReceived.Value(),
			"resetsSent":      st.TCP.ResetsSent.Value(),
			"resets":          st.TCP.ResetsReceived.Value(),
			"segSendErrors":   st.TCP.SegmentSendErrors.Value(),
			"slowStartRtx":    st.TCP.SlowStartRetransmits.Value(),
		}
	}))
}

func (t *netTun) File() *os.File             { return nil }
func (t *netTun) Name() (string, error)      { return "clawpatrol-wg", nil }
func (t *netTun) MTU() (int, error)          { return t.mtu, nil }
func (t *netTun) Events() <-chan wgtun.Event { return t.events }
func (t *netTun) BatchSize() int             { return tunBatchSize }

// tunBatchSize lets wg-go pull up to N packets per Read syscall.
// Each packet otherwise costs one channel recv + one Read trip
// through wg-go's encryption pipeline. Batching amortizes the per-
// packet overhead under burst traffic. 128 is what wireguard-go's
// own kernel-tun adapter targets.
const tunBatchSize = 128

func (t *netTun) Read(bufs [][]byte, sizes []int, offset int) (int, error) {
	pkt, ok := <-t.incomingPacket
	if !ok {
		return 0, os.ErrClosed
	}
	sizes[0] = copy(bufs[0][offset:], pkt)
	wgTxPackets.Add(1)
	wgTxBytes.Add(int64(sizes[0]))
	count := 1
	for count < len(bufs) {
		select {
		case more, ok := <-t.incomingPacket:
			if !ok {
				return count, os.ErrClosed
			}
			sizes[count] = copy(bufs[count][offset:], more)
			wgTxPackets.Add(1)
			wgTxBytes.Add(int64(sizes[count]))
			count++
		default:
			return count, nil
		}
	}
	return count, nil
}

func (t *netTun) Write(bufs [][]byte, offset int) (int, error) {
	for _, b := range bufs {
		pkt := b[offset:]
		if len(pkt) == 0 {
			continue
		}
		pkb := stack.NewPacketBuffer(stack.PacketBufferOptions{
			Payload: buffer.MakeWithData(pkt),
		})
		switch pkt[0] >> 4 {
		case 4:
			t.ep.InjectInbound(header.IPv4ProtocolNumber, pkb)
		case 6:
			t.ep.InjectInbound(header.IPv6ProtocolNumber, pkb)
		default:
			pkb.DecRef()
		}

	}
	return len(bufs), nil
}

func (t *netTun) Close() error {
	if t.closed {
		return nil
	}
	t.closed = true
	t.stack.RemoveNIC(1)
	t.stack.Close()
	close(t.events)
	close(t.done)
	close(t.incomingPacket)
	return nil
}

type WGServer struct {
	tun      *netTun
	dev      *device.Device
	serverIP netip.Addr
	// prefix is wireguard.subnet_cidr. It maps peer IPv4 addresses to their
	// fd77:: IPv6 addresses and back.
	prefix    netip.Prefix
	publicKey string  // hex-encoded, derived from the private key at boot
	db        *sql.DB // wg_peers row store
}

// globalWG / globalDB are set at gateway boot. The onboarder reads
// them to register peers + allocate IPs without a circular dependency
// on the gateway struct.
var (
	globalWG *WGServer
	globalDB *sql.DB
)

func setWGServer(s *WGServer) { globalWG = s }
func setDB(d *sql.DB)         { globalDB = d }

// GatewayTunnelIP is the gateway's own address inside the WireGuard subnet
func (s *WGServer) GatewayTunnelIP() netip.Addr { return s.serverIP }

// StartWGServer brings up a userspace WG endpoint listening on
// 0.0.0.0:<ListenPort>. Server private key is read from the
// wg_server_key sqlite row; if missing, generated and persisted on
// first boot. Stable across restarts so onboarded peers keep working.
func StartWGServer(ts JoinConfig) (*WGServer, error) {
	if ts.WGSubnetCIDR == "" {
		return nil, fmt.Errorf("wireguard: wg_subnet_cidr required")
	}
	// The server binds wireguard.listen_port (default 51820). The
	// endpoint's port is purely client-advertised (it may differ from
	// the bind port under NAT/split-host) and must NOT drive the bind.
	listenPort := wgBindPort(ts.WGListenPort)

	priv, err := loadOrGenWGServerKey(globalDB)
	if err != nil {
		return nil, err
	}

	prefix, err := netip.ParsePrefix(ts.WGSubnetCIDR)
	if err != nil {
		return nil, fmt.Errorf("wg subnet: %w", err)
	}
	serverIP := prefix.Addr().Next() // x.x.x.1
	serverIP6 := wg6FromV4(prefix, serverIP)

	mtu := ts.WGMTU
	if mtu == 0 {
		mtu = config.WireGuardDefaultMTU
	}
	tun, err := newNetTUN(serverIP, serverIP6, mtu)
	if err != nil {
		return nil, err
	}
	dev := device.NewDevice(tun, newGSOFallbackBind("wireguard"),
		device.NewLogger(device.LogLevelError, "[wg] "))
	if err := dev.IpcSet(fmt.Sprintf("private_key=%s\nlisten_port=%d\n", priv, listenPort)); err != nil {
		return nil, fmt.Errorf("wg ipc: %w", err)
	}
	if err := dev.Up(); err != nil {
		return nil, fmt.Errorf("wg up: %w", err)
	}
	pub, err := wgPubFromPrivHex(priv)
	if err != nil {
		return nil, fmt.Errorf("derive pub: %w", err)
	}
	srv := &WGServer{tun: tun, dev: dev, serverIP: serverIP, prefix: prefix, publicKey: pub, db: globalDB}
	// Replay persisted (pubkey → ip) pairs into the in-memory device
	// so reboots don't strand existing clients.
	//
	// Must register BOTH the v4 /32 and the v6 fd77::<n>/128 allowed_ip
	// to match AddPeer. Replaying v4 only meant peers whose client-side
	// ULA was active (gateway-emitted wg-quick now sets v6 too) had
	// their fd77:: outbound packets land at a peer with no matching
	// allowed_ip → dropped → client thinks the gateway is unreachable
	// after every restart, fixed only by re-joining.
	for pubkey, ip := range srv.loadPeers() {
		v6 := wg6FromV4(prefix, netip.MustParseAddr(ip))
		_ = dev.IpcSet(fmt.Sprintf(
			"public_key=%s\nreplace_allowed_ips=true\nallowed_ip=%s/32\nallowed_ip=%s/128\n",
			pubkey, ip, v6.String()))
	}
	return srv, nil
}

// AddPeer registers a peer (after admin approval). Idempotent — same
// pubkey overwrites previous AllowedIPs. Any prior peer holding this
// WG-side IP is REVOKED from the wg-go trie + the wg_peers table so
// only one /32-owner exists. Accumulated ghost peers from previous
// onboards otherwise win the trie race on restart and silently drop
// the current client's traffic.
func (s *WGServer) AddPeer(pubkeyHex, peerIP string) error {
	allocateWGPeerMu.Lock()
	defer allocateWGPeerMu.Unlock()
	return s.addPeerLocked(pubkeyHex, peerIP)
}

// addPeerLocked persists the allocation, then updates the WireGuard device.
// A failed database write leaves the device unchanged. Caller holds
// allocateWGPeerMu.
func (s *WGServer) addPeerLocked(pubkeyHex, peerIP string) error {
	var stale []string
	if s.db != nil {
		var err error
		if stale, err = s.persistPeerLocked(pubkeyHex, peerIP); err != nil {
			return err
		}
	}
	for _, k := range stale {
		_ = s.dev.IpcSet(fmt.Sprintf("public_key=%s\nremove=true\n", k))
	}
	peerIP6 := s.peerIP6(netip.MustParseAddr(peerIP))
	return s.dev.IpcSet(fmt.Sprintf(
		"public_key=%s\nreplace_allowed_ips=true\nallowed_ip=%s/32\nallowed_ip=%s/128\n",
		pubkeyHex, peerIP, peerIP6.String(),
	))
}

// persistPeerLocked deletes the other keys on peerIP and upserts pubkeyHex
// in one transaction. It returns the deleted keys.
func (s *WGServer) persistPeerLocked(pubkeyHex, peerIP string) ([]string, error) {
	tx, err := s.db.Begin()
	if err != nil {
		return nil, err
	}
	defer func() { _ = tx.Rollback() }()
	stale, err := peerKeysForIPExcept(tx, peerIP, pubkeyHex)
	if err != nil {
		return nil, fmt.Errorf("query existing peer for %s: %w", peerIP, err)
	}
	for _, k := range stale {
		if _, err := tx.Exec("DELETE FROM wg_peers WHERE pubkey = ?", k); err != nil {
			return nil, fmt.Errorf("delete replaced peer %s: %w", k, err)
		}
	}
	if _, err := tx.Exec(`
		INSERT INTO wg_peers (pubkey, ip, added_ns) VALUES (?, ?, ?)
		ON CONFLICT(pubkey) DO UPDATE SET ip = excluded.ip
	`, pubkeyHex, peerIP, time.Now().UnixNano()); err != nil {
		return nil, err
	}
	return stale, tx.Commit()
}

func peerKeysForIPExcept(db interface {
	Query(string, ...any) (*sql.Rows, error)
}, peerIP, exceptPubkey string) ([]string, error) {
	rows, err := db.Query("SELECT pubkey FROM wg_peers WHERE ip = ? AND pubkey != ?", peerIP, exceptPubkey)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	var keys []string
	for rows.Next() {
		var key string
		if err := rows.Scan(&key); err != nil {
			return nil, err
		}
		keys = append(keys, key)
	}
	return keys, rows.Err()
}

// allocatePeer selects and persists a free client /32 as one critical section.
func (s *WGServer) allocatePeer(ts JoinConfig, pubkeyHex string) (string, error) {
	allocateWGPeerMu.Lock()
	defer allocateWGPeerMu.Unlock()
	return s.allocatePeerLocked(ts, pubkeyHex)
}

func (s *WGServer) allocatePeerLocked(ts JoinConfig, pubkeyHex string) (string, error) {
	ip, err := allocateWGPeerIPLocked(s.db, ts)
	if err != nil {
		return "", err
	}
	if err := s.addPeerLocked(pubkeyHex, ip); err != nil {
		return "", fmt.Errorf("add peer %s: %w", ip, err)
	}
	return ip, nil
}

// errWGKeyHeldByDurablePeer is returned when an enrollment presents the
// public key of a non-enrolled (durable) peer.
var errWGKeyHeldByDurablePeer = errors.New("wireguard public key belongs to a non-enrolled peer")

// wgKeyHeldByDurablePeer reports whether pubkeyHex is on a wg_peers row that
// is not an enrollment.
func wgKeyHeldByDurablePeer(db *sql.DB, pubkeyHex string) (bool, error) {
	if db == nil {
		return false, nil
	}
	var enrolled int
	err := db.QueryRow(`SELECT enrolled FROM wg_peers WHERE pubkey = ?`, pubkeyHex).Scan(&enrolled)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, fmt.Errorf("look up wireguard peer key: %w", err)
	}
	return enrolled == 0, nil
}

// refuseDurableKeyLocked must run before addPeerLocked: its upsert moves the
// key's row and its IpcSet moves the key's allowed IPs on the live device.
// Caller holds allocateWGPeerMu.
func (s *WGServer) refuseDurableKeyLocked(pubkeyHex string) error {
	held, err := wgKeyHeldByDurablePeer(s.db, pubkeyHex)
	if err != nil {
		return err
	}
	if held {
		return errWGKeyHeldByDurablePeer
	}
	return nil
}

// allocateEnrolledPeer is allocatePeer for workload enrollment. It refuses a
// public key that a durable peer holds.
func (s *WGServer) allocateEnrolledPeer(ts JoinConfig, pubkeyHex string) (string, error) {
	allocateWGPeerMu.Lock()
	defer allocateWGPeerMu.Unlock()
	if err := s.refuseDurableKeyLocked(pubkeyHex); err != nil {
		return "", err
	}
	return s.allocatePeerLocked(ts, pubkeyHex)
}

// addEnrolledPeer is AddPeer for workload enrollment. It refuses a public key
// that a durable peer holds.
func (s *WGServer) addEnrolledPeer(pubkeyHex, peerIP string) error {
	allocateWGPeerMu.Lock()
	defer allocateWGPeerMu.Unlock()
	if err := s.refuseDurableKeyLocked(pubkeyHex); err != nil {
		return err
	}
	return s.addPeerLocked(pubkeyHex, peerIP)
}

// allocateWGPeerIPLocked returns the next free client /32 from WGSubnetCIDR.
// It searches next-fit: from the address after the newest wg_peers row,
// wrapping at the end of the subnet. A released address is then reused only
// after the rest of the subnet, so a new peer rarely takes the address (and
// the dashboard history) of a peer that just left.
// Caller holds allocateWGPeerMu, and must persist the result before releasing
// it so another caller cannot select the same address.
func allocateWGPeerIPLocked(db *sql.DB, ts JoinConfig) (string, error) {
	used := map[string]bool{}
	var newest netip.Addr
	if db != nil {
		var err error
		used, err = usedWGPeerIPs(db)
		if err != nil {
			return "", fmt.Errorf("read wireguard peer allocations: %w", err)
		}
		newest, err = newestWGPeerIP(db)
		if err != nil {
			return "", fmt.Errorf("read newest wireguard peer: %w", err)
		}
	}
	_, cidr, err := net.ParseCIDR(ts.WGSubnetCIDR)
	if err != nil {
		return "", err
	}
	base := cidr.IP.To4()
	if base == nil {
		return "", fmt.Errorf("wireguard subnet must be IPv4")
	}
	ones, _ := cidr.Mask.Size()
	size := uint32(1) << uint(32-ones)
	if size < 4 {
		return "", fmt.Errorf("wireguard subnet %s is too small", ts.WGSubnetCIDR)
	}
	network := binary.BigEndian.Uint32(base)
	// Usable offsets are 2..size-2: skip the network address (offset 0), the
	// gateway's own .1 (offset 1), and the broadcast (offset size-1).
	const first = uint32(2)
	span := size - 3
	start := first
	if newest.Is4() {
		n := newest.As4()
		if off := binary.BigEndian.Uint32(n[:]) - network; off >= first && off < size-1 {
			start = off + 1
		}
	}
	for i := uint32(0); i < span; i++ {
		off := first + (start-first+i)%span
		var b [4]byte
		binary.BigEndian.PutUint32(b[:], network+off)
		ip := net.IP(b[:]).String()
		if !used[ip] {
			return ip, nil
		}
	}
	return "", fmt.Errorf("wireguard subnet %s exhausted", ts.WGSubnetCIDR)
}

// newestWGPeerIP returns the address of the most recently added wg_peers row,
// or the zero Addr when there is none.
func newestWGPeerIP(db *sql.DB) (netip.Addr, error) {
	var ip string
	err := db.QueryRow(`SELECT ip FROM wg_peers ORDER BY added_ns DESC LIMIT 1`).Scan(&ip)
	if errors.Is(err, sql.ErrNoRows) {
		return netip.Addr{}, nil
	}
	if err != nil {
		return netip.Addr{}, err
	}
	// A malformed row yields the zero Addr, and the search starts at .2.
	addr, _ := netip.ParseAddr(ip)
	return addr, nil
}

func usedWGPeerIPs(db *sql.DB) (map[string]bool, error) {
	rows, err := db.Query("SELECT ip FROM wg_peers")
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	used := map[string]bool{}
	for rows.Next() {
		var ip string
		if err := rows.Scan(&ip); err != nil {
			return nil, err
		}
		used[ip] = true
	}
	return used, rows.Err()
}

// wgHostMask returns the IPv4 bits that the fd77:: address carries: the host
// bits of prefix, and always the last octet. For a /24 or narrower prefix
// that is the last octet only, so those peers keep fd77::<last-octet>.
func wgHostMask(prefix netip.Prefix) uint32 {
	var m uint32
	if bits := prefix.Bits(); bits >= 0 && bits < 32 {
		m = ^uint32(0) >> uint(bits)
	}
	return m | 0xff
}

// wg6FromV4 derives the per-peer IPv6 address from a peer's wg v4 address:
// fd77:: plus the address's host bits within prefix (see wgHostMask). ULA
// prefix; matches unclaw's scheme so no extra HCL config is needed.
func wg6FromV4(prefix netip.Prefix, v4 netip.Addr) netip.Addr {
	if !v4.Is4() {
		return netip.Addr{}
	}
	o := v4.As4()
	var b [16]byte
	b[0] = 0xfd
	b[1] = 0x77
	binary.BigEndian.PutUint32(b[12:], binary.BigEndian.Uint32(o[:])&wgHostMask(prefix))
	return netip.AddrFrom16(b)
}

// wgV4FromV6 is the inverse of wg6FromV4. ok is false for an address that
// wg6FromV4 cannot return for prefix.
func wgV4FromV6(prefix netip.Prefix, v6 netip.Addr) (netip.Addr, bool) {
	network := prefix.Masked().Addr()
	if !v6.Is6() || v6.Is4In6() || !network.Is4() {
		return netip.Addr{}, false
	}
	b := v6.As16()
	if b[0] != 0xfd || b[1] != 0x77 {
		return netip.Addr{}, false
	}
	for _, x := range b[2:12] {
		if x != 0 {
			return netip.Addr{}, false
		}
	}
	mask := wgHostMask(prefix)
	host := binary.BigEndian.Uint32(b[12:])
	if host&^mask != 0 {
		return netip.Addr{}, false
	}
	n := network.As4()
	var out [4]byte
	binary.BigEndian.PutUint32(out[:], binary.BigEndian.Uint32(n[:])&^mask|host)
	return netip.AddrFrom4(out), true
}

// peerIP6 returns the fd77:: address of a peer's IPv4 address.
func (s *WGServer) peerIP6(v4 netip.Addr) netip.Addr { return wg6FromV4(s.prefix, v4) }

// EnablePromiscuousForwarder turns the netstack into an L3 sink.
// SYNs to ANY destination IP/port reach `tcpHandler`; the wrapped
// net.Conn already carries the original 4-tuple via
// TransportEndpointID. Mirrors unclaw/smoltcp's set_any_ip + dynamic
// listener pool model.
//
// udpRefuse is consulted first, before any endpoint exists for the
// flow: returning true rejects it and gVisor answers with ICMP port
// unreachable sourced from the original destination (the stack runs
// with spoofing on, so it can source from any address), which a
// connected UDP socket on the peer surfaces as ECONNREFUSED. Used to
// refuse UDP/443 (QUIC) so HTTP/3 clients fall back to TCP/443 at once.
// Pass nil to refuse nothing.
//
// udpHandler is consulted next, on the accepted flow: it may take
// over (return true) — used for DNS interception so the gateway can
// answer A queries with VIPs for SSH-able hostnames — or pass (return
// false) to fall through to relayUDP, which shuttles datagrams to the
// real upstream over the host's network. Pass nil for the all-relay
// default.
//
// Caller dispatches TCP by dstPort (e.g. 443 → MITM, dash port → mux,
// else → transparent relay to the real upstream IP).
func (s *WGServer) EnablePromiscuousForwarder(
	tcpHandler func(c net.Conn, dstIP string, dstPort uint16),
	udpRefuse func(dstPort uint16) bool,
	udpHandler func(c net.Conn, dstIP string, dstPort uint16) bool,
) error {
	st := s.tun.stack
	if err := st.SetPromiscuousMode(1, true); err != nil {
		return fmt.Errorf("set promiscuous: %v", err)
	}
	if err := st.SetSpoofing(1, true); err != nil {
		return fmt.Errorf("set spoofing: %v", err)
	}
	// 16384 in-flight SYNs covers many peers × many concurrent flows.
	// Default 1024 throttled multi-tenant whole-machine traffic:
	// browsers + system services + agent CLIs combined easily exceed
	// the cap, after which new SYNs sit queued at the netstack until
	// older requests Complete. tcp.NewForwarder allocates lazily, so
	// the higher bound only costs memory under actual load.
	fwd := tcp.NewForwarder(st, 1<<20, 16384, func(req *tcp.ForwarderRequest) {
		id := req.ID()
		var wq waiter.Queue
		ep, err := req.CreateEndpoint(&wq)
		if err != nil {
			req.Complete(true)
			return
		}
		req.Complete(false)
		c := gonet.NewTCPConn(&wq, ep)
		go tcpHandler(c, id.LocalAddress.String(), id.LocalPort)
	})
	st.SetTransportProtocolHandler(tcp.ProtocolNumber, fwd.HandlePacket)

	// UDP forwarder — refusal (ICMP unreachable, before an endpoint
	// exists), DNS interception (when udpHandler claims the flow) or
	// transparent relay (default).
	udpFwd := udp.NewForwarder(st, func(req *udp.ForwarderRequest) bool {
		id := req.ID()
		if udpRefuse != nil && udpRefuse(id.LocalPort) {
			// Returning false before CreateEndpoint is what makes
			// gVisor emit the port unreachable; closing an endpoint
			// afterwards would be a silent black hole instead.
			return false
		}
		var wq waiter.Queue
		ep, err := req.CreateEndpoint(&wq)
		if err != nil {
			return true
		}
		c := gonet.NewUDPConn(&wq, ep)
		dstIP := id.LocalAddress.String()
		dstPort := id.LocalPort
		go func() {
			if udpHandler != nil && udpHandler(c, dstIP, dstPort) {
				return
			}
			relayUDP(c, dstIP, dstPort)
		}()
		return true
	})
	st.SetTransportProtocolHandler(udp.ProtocolNumber, udpFwd.HandlePacket)
	return nil
}

// EndpointsByIP returns a map of allowed-IP → peer endpoint (the
// underlay source addr the wg handshake came from). Powers the
// dashboard "external IP" column so operators see the public address
// each device is dialing in from, not just the server-side /32.
func (s *WGServer) EndpointsByIP() map[string]string {
	out := map[string]string{}
	if s == nil || s.dev == nil {
		return out
	}
	cfg, err := s.dev.IpcGet()
	if err != nil {
		return out
	}
	var endpoint string
	var ips []string
	flush := func() {
		if endpoint == "" {
			return
		}
		host := endpoint
		if h, _, err := net.SplitHostPort(endpoint); err == nil {
			host = h
		}
		for _, ip := range ips {
			out[ip] = host
		}
	}
	for _, line := range strings.Split(cfg, "\n") {
		switch {
		case strings.HasPrefix(line, "public_key="):
			flush()
			endpoint = ""
			ips = ips[:0]
		case strings.HasPrefix(line, "endpoint="):
			endpoint = strings.TrimPrefix(line, "endpoint=")
		case strings.HasPrefix(line, "allowed_ip="):
			v := strings.TrimPrefix(line, "allowed_ip=")
			if i := strings.IndexByte(v, '/'); i > 0 {
				v = v[:i]
			}
			ips = append(ips, v)
		}
	}
	flush()
	return out
}

// PublicKey returns the server's WG pubkey (hex) — handed out to every
// onboarded client. wireguard-go's IpcGet exposes peer pubkeys, NOT
// the server's own; we derive ours from the saved private key at boot.
func (s *WGServer) PublicKey() (string, error) {
	if s.publicKey == "" {
		return "", fmt.Errorf("server publicKey not initialized")
	}
	return s.publicKey, nil
}

// udpRelayBufPool reuses 64KB UDP packet buffers across flows. Each
// relayUDP previously allocated 130KB of buffers per connection (two
// 65535-byte slices) that lived for the entire flow. Pool keeps a
// small set warm and recycles on close — saves ~13MB resident per 100
// concurrent UDP flows.
var udpRelayBufPool = sync.Pool{
	New: func() any {
		b := make([]byte, 65535)
		return &b
	},
}

// udpRelayIdleTimeout reclaims a relay flow that's gone silent. UDP has
// no FIN, so without it a flow whose client or upstream stops talking
// would leak both conns and both goroutines until process exit. Each
// side sets its own read deadline (no shared timer → no Reset race); a
// flow with no traffic from either end for this long is treated as dead.
// Matches the order of magnitude of tsnet's own netstack UDP forwarder.
const udpRelayIdleTimeout = 2 * time.Minute

// relayUDP shuttles datagrams between a netstack UDP conn (peer side)
// and the real upstream over the host's network. Both directions run
// until one half closes or idles out (udpRelayIdleTimeout).
func relayUDP(c net.Conn, dstIP string, dstPort uint16) {
	defer func() { _ = c.Close() }()
	addr, err := net.ResolveUDPAddr("udp", net.JoinHostPort(dstIP, fmt.Sprintf("%d", dstPort)))
	if err != nil {
		return
	}
	up, err := net.DialUDP("udp", nil, addr)
	if err != nil {
		return
	}
	defer func() { _ = up.Close() }()
	done := make(chan struct{}, 2)
	go func() {
		bp := udpRelayBufPool.Get().(*[]byte)
		defer udpRelayBufPool.Put(bp)
		buf := *bp
		for {
			_ = c.SetReadDeadline(time.Now().Add(udpRelayIdleTimeout))
			n, err := c.Read(buf)
			if err != nil {
				break
			}
			if _, err := up.Write(buf[:n]); err != nil {
				break
			}
		}
		done <- struct{}{}
	}()
	go func() {
		bp := udpRelayBufPool.Get().(*[]byte)
		defer udpRelayBufPool.Put(bp)
		buf := *bp
		for {
			_ = up.SetReadDeadline(time.Now().Add(udpRelayIdleTimeout))
			n, _, err := up.ReadFromUDP(buf)
			if err != nil {
				break
			}
			if _, err := c.Write(buf[:n]); err != nil {
				break
			}
		}
		done <- struct{}{}
	}()
	<-done
}

// wgDevPeerStat is the per-peer liveness subset of the device's IpcGet
type wgDevPeerStat struct {
	rxBytes       uint64
	lastHandshake time.Time
}

// PeerStats returns per-peer receive + handshake stats keyed by hex public
// key, parsed from the device's UAPI dump. It returns an error when the
// device is down or the dump fails.
func (s *WGServer) PeerStats() (map[string]wgDevPeerStat, error) {
	if s == nil || s.dev == nil {
		return nil, errors.New("wireguard device is not running")
	}
	uapi, err := s.dev.IpcGet()
	if err != nil {
		return nil, fmt.Errorf("wireguard device stats: %w", err)
	}
	return parseAllPeerStats(uapi), nil
}

func (s *WGServer) loadPeers() map[string]string {
	out := map[string]string{}
	if s.db == nil {
		return out
	}
	rows, err := s.db.Query("SELECT pubkey, ip FROM wg_peers")
	if err != nil {
		log.Printf("wireguard: load peers: query: %v", err)
		return out
	}
	defer func() { _ = rows.Close() }()
	for rows.Next() {
		var k, ip string
		if err := rows.Scan(&k, &ip); err != nil {
			log.Printf("wireguard: load peers: scan: %v", err)
			continue
		}
		out[k] = ip
	}
	if err := rows.Err(); err != nil {
		log.Printf("wireguard: load peers: iterate: %v", err)
		return map[string]string{}
	}
	return out
}

// RevokePeerByIP removes every peer assigned to ip from the wg-go
// device + the wg_peers table. Called when an operator deletes a
// device from the dashboard so the tunnel + the trie entry don't
// linger after the (owner, hostname) row is gone. On a database error
// the device keeps the peers, so a retry sees the same state.
func (s *WGServer) RevokePeerByIP(ip string) error {
	allocateWGPeerMu.Lock()
	defer allocateWGPeerMu.Unlock()
	return s.revokePeerByIPLocked(ip)
}

// revokePeerByIPLocked removes an allocation while holding allocateWGPeerMu.
func (s *WGServer) revokePeerByIPLocked(ip string) error {
	if s == nil || s.db == nil {
		return nil
	}
	keys, err := peerKeysForIPExcept(s.db, ip, "")
	if err != nil {
		return fmt.Errorf("query peers for %s: %w", ip, err)
	}
	if _, err := s.db.Exec("DELETE FROM wg_peers WHERE ip = ?", ip); err != nil {
		return fmt.Errorf("delete peers for %s: %w", ip, err)
	}
	for _, k := range keys {
		_ = s.dev.IpcSet(fmt.Sprintf("public_key=%s\nremove=true\n", k))
	}
	return nil
}

// loadOrGenWGServerKey returns the gateway's WG server private key in
// hex (the format wireguard-go's IpcSet expects). Reads from the
// wg_server_key sqlite row; mints + persists on first call.
func loadOrGenWGServerKey(db *sql.DB) (string, error) {
	if db == nil {
		return "", fmt.Errorf("wg server key: no db")
	}
	var priv string
	err := db.QueryRow(`SELECT priv_hex FROM wg_server_key WHERE id = 1`).Scan(&priv)
	if err == nil {
		return strings.TrimSpace(priv), nil
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return "", fmt.Errorf("wg server key read: %w", err)
	}
	priv, err = wgGenPrivateHex()
	if err != nil {
		return "", err
	}
	if _, err := db.Exec(
		`INSERT INTO wg_server_key (id, priv_hex, created_ns) VALUES (1, ?, ?)`,
		priv, time.Now().UnixNano(),
	); err != nil {
		return "", fmt.Errorf("wg server key insert: %w", err)
	}
	return priv, nil
}

func wgPubFromPrivHex(privHex string) (string, error) {
	priv, err := hex.DecodeString(strings.TrimSpace(privHex))
	if err != nil || len(priv) != 32 {
		return "", fmt.Errorf("invalid wg priv hex")
	}
	pub, err := curve25519.X25519(priv, curve25519.Basepoint)
	if err != nil {
		return "", err
	}
	return hex.EncodeToString(pub), nil
}

// wgGenPrivateHex returns a fresh WG private key in hex (the format
// wireguard-go's IpcSet expects).
func wgGenPrivateHex() (string, error) {
	var b [32]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	// curve25519 clamping
	b[0] &= 248
	b[31] &= 127
	b[31] |= 64
	return hex.EncodeToString(b[:]), nil
}

// wgGenKeypair returns (privKeyB64, pubKeyHex, pubKeyB64). Client conf
// files use base64; wireguard-go's IpcSet uses hex.
func wgGenKeypair() (string, string, string, error) {
	var priv [32]byte
	if _, err := rand.Read(priv[:]); err != nil {
		return "", "", "", err
	}
	priv[0] &= 248
	priv[31] &= 127
	priv[31] |= 64
	pub, err := curve25519.X25519(priv[:], curve25519.Basepoint)
	if err != nil {
		return "", "", "", err
	}
	return base64.StdEncoding.EncodeToString(priv[:]),
		hex.EncodeToString(pub),
		base64.StdEncoding.EncodeToString(pub),
		nil
}

func hexToB64(h string) (string, error) {
	b, err := hex.DecodeString(strings.TrimSpace(h))
	if err != nil {
		return "", err
	}
	return base64.StdEncoding.EncodeToString(b), nil
}

type wireguardOnboarder struct {
	ts JoinConfig
}

// wgClientEndpoint returns the host:port string clients should put in
// their WireGuard `Endpoint =` line.
//
//   - port: parsed from wgEndpoint, falling back to the configured
//     listen_port (default 51820) when wgEndpoint is empty or omits a
//     port.
//   - host: if wgEndpoint specifies a non-wildcard host (anything
//     other than empty / "0.0.0.0" / "::"), that host wins — the
//     escape hatch for split-host deployments where the WG listener
//     and the dashboard are on different IPs. Otherwise host is
//     parsed from publicURL.
//
// Server-side, wgEndpoint's host is reserved for future
// bind-to-interface support (wireguard-go's DefaultBind doesn't
// support address-bound listening yet).
func wgClientEndpoint(wgEndpoint, publicURL string, listenPort int) (string, error) {
	port := wgBindPort(listenPort)
	var hostOverride string
	if wgEndpoint != "" {
		h, p, err := net.SplitHostPort(wgEndpoint)
		if err != nil {
			return "", fmt.Errorf("wg_endpoint %q: %w", wgEndpoint, err)
		}
		if p != "" {
			n, err := strconv.Atoi(p)
			if err != nil {
				return "", fmt.Errorf("wg_endpoint port %q: %w", p, err)
			}
			port = n
		}
		if h != "" && h != "0.0.0.0" && h != "::" {
			hostOverride = h
		}
	}
	if hostOverride == "" {
		if publicURL == "" {
			return "", fmt.Errorf("cannot derive WG client endpoint: set public_url or pin a non-wildcard host in wg_endpoint")
		}
		u, err := url.Parse(publicURL)
		if err != nil {
			return "", fmt.Errorf("public_url %q: %w", publicURL, err)
		}
		hostOverride = u.Hostname()
		if hostOverride == "" {
			return "", fmt.Errorf("public_url %q has no host", publicURL)
		}
	}
	return net.JoinHostPort(hostOverride, strconv.Itoa(port)), nil
}

func (w *wireguardOnboarder) MintKey(_ context.Context, reuseIP string, _ bool) (string, string, string, error) {
	if w.ts.WGSubnetCIDR == "" {
		return "", "", "", fmt.Errorf("wireguard not configured (set wg_subnet_cidr)")
	}
	clientEndpoint, err := wgClientEndpoint(w.ts.WGEndpoint, w.ts.PublicURL, w.ts.WGListenPort)
	if err != nil {
		return "", "", "", err
	}
	if globalWG == nil {
		return "", "", "", fmt.Errorf("wireguard server not started")
	}
	clientPrivB64, clientPubHex, _, err := wgGenKeypair()
	if err != nil {
		return "", "", "", err
	}
	var ip string
	if reuseIP != "" {
		// Re-running `clawpatrol join` from the same machine — recycle the
		// /32 previously bound to (owner, hostname) so the dashboard keeps
		// one row per device. AddPeer evicts the stale pubkey on the same
		// IP from both the wg-go trie and wg_peers.
		ip = reuseIP
		if err := globalWG.AddPeer(clientPubHex, ip); err != nil {
			return "", "", "", fmt.Errorf("wg add peer: %w", err)
		}
	} else {
		ip, err = globalWG.allocatePeer(w.ts, clientPubHex)
		if err != nil {
			return "", "", "", err
		}
	}
	serverPub, err := globalWG.PublicKey()
	if err != nil {
		return "", "", "", fmt.Errorf("wg server pub: %w", err)
	}
	serverPubB64, err := hexToB64(serverPub)
	if err != nil {
		return "", "", "", err
	}
	// PostUp/PostDown rewrite /etc/resolv.conf so libc lookups flow
	// through the tunnel (UDP/53 → 1.1.1.1 → gateway UDP forwarder).
	// Avoiding `DNS =` because wg-quick needs resolvconf/openresolv
	// for that, which many minimal images lack. Backup-then-restore
	// keeps system DNS sane after `wg-quick down`.
	ip6 := globalWG.peerIP6(netip.MustParseAddr(ip)).String()
	conf := fmt.Sprintf(`[Interface]
PrivateKey = %s
Address = %s/32, %s/128
PostUp = cp /etc/resolv.conf /etc/resolv.conf.clawpatrol.bak 2>/dev/null; printf 'nameserver 1.1.1.1\nnameserver 8.8.8.8\n' > /etc/resolv.conf
PostDown = mv /etc/resolv.conf.clawpatrol.bak /etc/resolv.conf 2>/dev/null || true

[Peer]
PublicKey = %s
Endpoint = %s
AllowedIPs = 0.0.0.0/0, ::/0
PersistentKeepalive = 25
`, clientPrivB64, ip, ip6, serverPubB64, clientEndpoint)
	return conf, "wireguard://" + w.iface(), ip, nil
}

func (w *wireguardOnboarder) iface() string {
	if w.ts.WGInterface != "" {
		return w.ts.WGInterface
	}
	return "clawpatrol"
}
