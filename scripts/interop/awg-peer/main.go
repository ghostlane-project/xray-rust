//go:build linux

// Command awg-peer is an AmneziaWG server for interoperability tests and speed
// runs: amneziawg-go over its userspace netstack, on loopback, without root.
//
// It reads the device's UAPI lines from stdin up to a line "up", prints
// "LISTEN <port>" and serves until stdin closes. Behind the tunnel, at
// 10.77.0.1:
//
//	TCP 7  echo          UDP 7  echo
//	TCP 19 endless download
//	TCP 9  sink: chunks behind a 4-byte big-endian length, and a zero length
//	       is answered with the 8-byte count of what came
//
// With -socks it is the other side of a speed run instead: it connects to the
// download or the sink through a SOCKS5 proxy and prints the Gbit/s.
package main

import (
	"bufio"
	"encoding/binary"
	"flag"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"strings"
	"syscall"
	"time"

	"github.com/amnezia-vpn/amneziawg-go/v3/conn"
	"github.com/amnezia-vpn/amneziawg-go/v3/device"
	"github.com/amnezia-vpn/amneziawg-go/v3/tun/netstack"
)

const inner = "10.77.0.1"

func main() {
	socks := flag.String("socks", "", "measure through this SOCKS5 proxy instead of serving")
	upload := flag.Bool("upload", false, "with -socks: upload to the sink")
	seconds := flag.Int("seconds", 5, "with -socks: how long to measure")
	flag.Parse()
	var err error
	if *socks != "" {
		err = measure(*socks, *upload, time.Duration(*seconds)*time.Second)
	} else {
		err = serve()
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "awg-peer:", err)
		os.Exit(1)
	}
}

func serve() error {
	input := bufio.NewReader(os.Stdin)
	var uapi strings.Builder
	for {
		line, err := input.ReadString('\n')
		if err != nil {
			return fmt.Errorf("reading the configuration: %w", err)
		}
		if line == "up\n" {
			break
		}
		uapi.WriteString(line)
	}
	tun, tnet, err := netstack.CreateNetTUN([]netip.Addr{netip.MustParseAddr(inner)}, nil, 1420)
	if err != nil {
		return err
	}
	bind := conn.NewDefaultBind()
	dev := device.NewDevice(tun, bind, device.NewLogger(device.LogLevelError, "awg-peer: "))
	defer dev.Close()
	if err := dev.IpcSet(uapi.String()); err != nil {
		return err
	}
	if err := dev.Up(); err != nil {
		return err
	}
	if err := loopbackOnly(bind); err != nil {
		return err
	}
	if err := services(tnet); err != nil {
		return err
	}
	state, err := dev.IpcGet()
	if err != nil {
		return err
	}
	for _, line := range strings.Split(state, "\n") {
		if port, found := strings.CutPrefix(line, "listen_port="); found {
			fmt.Println("LISTEN", port)
		}
	}
	_, err = io.Copy(io.Discard, input)
	return err
}

// The reference's bind listens on every address; hold its sockets to loopback.
func loopbackOnly(bind conn.Bind) error {
	peek, ok := bind.(conn.PeekLookAtSocketFd)
	if !ok {
		return fmt.Errorf("the bind does not show its sockets")
	}
	for _, socket := range []func() (int, error){peek.PeekLookAtSocketFd4, peek.PeekLookAtSocketFd6} {
		fd, err := socket()
		if err != nil {
			return err
		}
		if err := syscall.SetsockoptString(fd, syscall.SOL_SOCKET, syscall.SO_BINDTODEVICE, "lo"); err != nil {
			return fmt.Errorf("binding to loopback: %w", err)
		}
	}
	return nil
}

func services(tnet *netstack.Net) error {
	for port, handle := range map[int]func(net.Conn){7: echo, 9: sink, 19: endless} {
		listener, err := tnet.ListenTCP(&net.TCPAddr{Port: port})
		if err != nil {
			return err
		}
		go func() {
			for {
				stream, err := listener.Accept()
				if err != nil {
					return
				}
				go func() {
					defer stream.Close()
					handle(stream)
				}()
			}
		}()
	}
	datagrams, err := tnet.ListenUDP(&net.UDPAddr{Port: 7})
	if err != nil {
		return err
	}
	go func() {
		buffer := make([]byte, 65535)
		for {
			n, from, err := datagrams.ReadFrom(buffer)
			if err != nil {
				return
			}
			_, _ = datagrams.WriteTo(buffer[:n], from)
		}
	}()
	return nil
}

func echo(stream net.Conn) { _, _ = io.Copy(stream, stream) }

func endless(stream net.Conn) {
	buffer := make([]byte, 64<<10)
	for {
		if _, err := stream.Write(buffer); err != nil {
			return
		}
	}
}

func sink(stream net.Conn) {
	var total uint64
	var length [4]byte
	for {
		if _, err := io.ReadFull(stream, length[:]); err != nil {
			return
		}
		n := binary.BigEndian.Uint32(length[:])
		if n == 0 {
			break
		}
		copied, err := io.CopyN(io.Discard, stream, int64(n))
		total += uint64(copied)
		if err != nil {
			return
		}
	}
	_ = binary.Write(stream, binary.BigEndian, total)
	_, _ = io.Copy(io.Discard, stream)
}

// connect asks a SOCKS5 proxy without authentication for the service behind
// the tunnel.
func connect(proxy string, port uint16) (net.Conn, error) {
	stream, err := net.DialTimeout("tcp", proxy, 5*time.Second)
	if err != nil {
		return nil, err
	}
	request := []byte{5, 1, 0, 5, 1, 0, 1}
	request = append(request, netip.MustParseAddr(inner).AsSlice()...)
	request = binary.BigEndian.AppendUint16(request, port)
	if _, err := stream.Write(request[:3]); err != nil {
		return nil, err
	}
	var chosen [2]byte
	if _, err := io.ReadFull(stream, chosen[:]); err != nil {
		return nil, err
	}
	if _, err := stream.Write(request[3:]); err != nil {
		return nil, err
	}
	var reply [10]byte
	if _, err := io.ReadFull(stream, reply[:]); err != nil {
		return nil, err
	}
	if reply[1] != 0 {
		return nil, fmt.Errorf("the proxy answered %d", reply[1])
	}
	return stream, nil
}

func measure(proxy string, upload bool, length time.Duration) error {
	port := uint16(19)
	if upload {
		port = 9
	}
	stream, err := connect(proxy, port)
	if err != nil {
		return err
	}
	defer stream.Close()
	_ = stream.SetDeadline(time.Now().Add(length + 30*time.Second))
	buffer := make([]byte, 4+64<<10)
	start := time.Now()
	var total uint64
	if upload {
		binary.BigEndian.PutUint32(buffer, 64<<10)
		for time.Since(start) < length {
			if _, err := stream.Write(buffer); err != nil {
				return err
			}
		}
		if _, err := stream.Write(make([]byte, 4)); err != nil {
			return err
		}
		if err := binary.Read(stream, binary.BigEndian, &total); err != nil {
			return err
		}
	} else {
		for time.Since(start) < length {
			n, err := stream.Read(buffer)
			if err != nil {
				return err
			}
			total += uint64(n)
		}
	}
	fmt.Printf("%.3f Gbit/s\n", float64(total)*8/time.Since(start).Seconds()/1e9)
	return nil
}
