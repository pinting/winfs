// SPDX-License-Identifier: LGPL-2.1-or-later
// Copyright (C) 2026 Dénes Tornyi

// Package nbdcache is an NBD server that behaves like a disk with a volatile write cache.
//
// Writes are acknowledged at once but only become durable on FLUSH (or with FUA). On a
// simulated power cut (Crash) every not-yet-durable atom (a physical sector, normally the
// encryption sector size) independently ends up with one of the versions written to it
// since the last flush, or keeps its durable content: any outcome a real disk with a
// volatile cache may legally produce. Reads see the newest data, as on a real disk.
//
// So data that the guest wrote but never flushed is really lost, unlike with a plain QEMU
// reset, and a missing or misordered flush in the stack under test shows up as corruption
// after the "power cut". QEMU connects to the server's Unix socket (blockdev driver "nbd").
package nbdcache

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"net"
	"os"
	"sort"
	"sync"
	"time"
)

const (
	nbdMagic        = 0x4e42444d41474943 // "NBDMAGIC"
	ihaveopt        = 0x49484156454F5054
	optReplyMagic   = 0x3e889045565a9
	reqMagic        = 0x25609513
	simpleReplyMagc = 0x67446698

	optExportName, optAbort, optList, optInfo, optGo = 1, 2, 3, 6, 7
	repAck, repServer, repInfo                       = 1, 2, 3
	repErrUnsup                                      = 1<<31 + 1
	infoExport, infoBlockSize                        = 0, 3

	cmdRead, cmdWrite, cmdDisc, cmdFlush, cmdTrim, cmdWriteZeroes = 0, 1, 2, 3, 4, 6
	cmdFlagFUA                                                    = 1
	// HAS_FLAGS, SEND_FLUSH, SEND_FUA, SEND_TRIM, SEND_WRITE_ZEROES
	transmissionFlags = 1 | 4 | 8 | 0x20 | 0x40

	eIO, eInval, eNoSpc = 5, 22, 28
)

// Stats are the disk's counters.
type Stats struct {
	Reads          int `json:"reads"`
	Writes         int `json:"writes"`
	FUAWrites      int `json:"fua_writes"`
	Flushes        int `json:"flushes"`
	Trims          int `json:"trims"`
	WriteZeroes    int `json:"write_zeroes"`
	BytesWritten   int64
	Crashes        int `json:"crashes"`
	FailedWhileOff int
	PendingAtoms   int `json:"pending_atoms"`
	Clients        int
}

// CrashResult summarizes a power cut.
type CrashResult struct {
	Applied      int    // pending atoms that reached the medium (some version)
	Dropped      int    // pending atoms lost
	OlderVersion int    // applied atoms that got an older version than the last one written
	K            string // the write request the cut happened before ("idle": no write came)
}

func (r CrashResult) String() string {
	return fmt.Sprintf("{applied %d, dropped %d, older version %d, cut before write %s}", r.Applied, r.Dropped, r.OlderVersion, r.K)
}

// Server is one simulated disk.
type Server struct {
	mu      sync.Mutex
	path    string
	f       *os.File
	size    int64
	atom    int64
	pending map[int64][][]byte // atom index -> versions written since the last flush, oldest first
	off     bool               // powered off by a crash
	armed   *armedCrash
	stats   Stats
	clients int
	ln      net.Listener
	Socket  string
}

type armedCrash struct {
	seed  uint64
	p     float64
	left  int
	done  chan CrashResult
	fired bool
}

// Start serves image (read-write) on a Unix socket at sock; atom is the unit a power cut
// keeps or loses as a whole.
func Start(image, sock string, atom int) (*Server, error) {
	f, err := os.OpenFile(image, os.O_RDWR, 0)
	if err != nil {
		return nil, err
	}
	st, err := f.Stat()
	if err != nil {
		f.Close()
		return nil, err
	}
	_ = os.Remove(sock)
	ln, err := net.Listen("unix", sock)
	if err != nil {
		f.Close()
		return nil, err
	}
	s := &Server{path: image, f: f, size: st.Size(), atom: int64(atom), pending: map[int64][][]byte{}, ln: ln, Socket: sock}
	go s.accept()
	return s, nil
}

// Stop closes the socket and the image (unflushed writes are dropped).
func (s *Server) Stop() {
	s.ln.Close()
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.f != nil {
		s.f.Close()
		s.f = nil
	}
	_ = os.Remove(s.Socket)
}

// Stats returns the counters.
func (s *Server) Stats() Stats {
	s.mu.Lock()
	defer s.mu.Unlock()
	st := s.stats
	st.PendingAtoms = len(s.pending)
	st.Clients = s.clients
	return st
}

// PowerOn makes the disk work again after a crash.
func (s *Server) PowerOn() {
	s.mu.Lock()
	s.off = false
	s.mu.Unlock()
}

// Crash cuts the power: each pending atom reaches the medium with probability p (in a
// random one of its versions), the rest are lost, and every request fails from then on.
// The cut happens just before the k-th write request that arrives after the call (k random
// in 1..1000), so it lands inside a write burst rather than in the quiet moment after a
// flush; if no write comes within 5 seconds it happens then.
func (s *Server) Crash(seed uint64, p float64) CrashResult {
	r := rand.New(rand.NewPCG(seed^0x5eed, 0))
	k := 1 + r.IntN(1000)
	a := &armedCrash{seed: seed, p: p, left: k, done: make(chan CrashResult, 1)}
	s.mu.Lock()
	s.armed = a
	s.mu.Unlock()
	select {
	case res := <-a.done:
		res.K = fmt.Sprint(k)
		return res
	case <-time.After(5 * time.Second):
	}
	s.mu.Lock()
	if !a.fired {
		s.armed = nil
		a.fired = true
		res := s.crashLocked(a.seed, a.p)
		s.mu.Unlock()
		res.K = "idle"
		return res
	}
	s.mu.Unlock()
	res := <-a.done
	res.K = fmt.Sprint(k)
	return res
}

func (s *Server) crashLocked(seed uint64, p float64) CrashResult {
	r := rand.New(rand.NewPCG(seed, 1))
	var res CrashResult
	idx := make([]int64, 0, len(s.pending))
	for a := range s.pending {
		idx = append(idx, a)
	}
	sort.Slice(idx, func(i, j int) bool { return idx[i] < idx[j] })
	for _, a := range idx {
		v := s.pending[a]
		if r.Float64() < p {
			k := r.IntN(len(v))
			if k != len(v)-1 {
				res.OlderVersion++
			}
			_, _ = s.f.WriteAt(v[k], a*s.atom)
			res.Applied++
		} else {
			res.Dropped++
		}
	}
	s.pending = map[int64][][]byte{}
	s.stats.Crashes++
	s.off = true
	return res
}

func (s *Server) durable(off, n int64) []byte {
	b := make([]byte, n)
	_, _ = s.f.ReadAt(b, off) // past EOF stays zero
	return b
}

func (s *Server) read(off, n int64) []byte {
	out := s.durable(off, n)
	if len(s.pending) == 0 {
		return out
	}
	for a := off / s.atom; a <= (off+n-1)/s.atom; a++ {
		if v := s.pending[a]; len(v) > 0 {
			st := a * s.atom
			lo, hi := max(st, off), min(st+s.atom, off+n)
			copy(out[lo-off:hi-off], v[len(v)-1][lo-st:hi-st])
		}
	}
	return out
}

func (s *Server) write(off int64, data []byte, fua bool) {
	n := int64(len(data))
	for a := off / s.atom; a <= (off+n-1)/s.atom; a++ {
		st := a * s.atom
		lo, hi := max(st, off), min(st+s.atom, off+n)
		var nv []byte
		if lo == st && hi == st+s.atom {
			nv = append([]byte(nil), data[lo-off:hi-off]...)
		} else {
			if v := s.pending[a]; len(v) > 0 {
				nv = append([]byte(nil), v[len(v)-1]...)
			} else {
				nv = s.durable(st, s.atom)
			}
			copy(nv[lo-st:hi-st], data[lo-off:hi-off])
		}
		if fua {
			_, _ = s.f.WriteAt(nv, st)
			delete(s.pending, a)
		} else {
			s.pending[a] = append(s.pending[a], nv)
		}
	}
}

// flush makes everything pending durable. No fsync: the image file's content *is* the
// durable state of the simulated disk (host crashes aren't simulated), and an fsync on a busy
// host can block every guest request for many seconds.
func (s *Server) flush() {
	for a, v := range s.pending {
		_, _ = s.f.WriteAt(v[len(v)-1], a*s.atom)
	}
	s.pending = map[int64][][]byte{}
}

func (s *Server) accept() {
	for {
		c, err := s.ln.Accept()
		if err != nil {
			return
		}
		s.mu.Lock()
		s.clients++
		s.mu.Unlock()
		go s.serve(c)
	}
}

func readFull(c net.Conn, n int) ([]byte, error) {
	b := make([]byte, n)
	_, err := io.ReadFull(c, b)
	return b, err
}

func (s *Server) handshake(c net.Conn) error {
	be := binary.BigEndian
	hello := make([]byte, 18)
	be.PutUint64(hello[0:], nbdMagic)
	be.PutUint64(hello[8:], ihaveopt)
	be.PutUint16(hello[16:], 1|2) // FIXED_NEWSTYLE, NO_ZEROES
	if _, err := c.Write(hello); err != nil {
		return err
	}
	cf, err := readFull(c, 4)
	if err != nil {
		return err
	}
	noZeroes := be.Uint32(cf)&2 != 0
	reply := func(opt, typ uint32, data []byte) error {
		h := make([]byte, 20)
		be.PutUint64(h[0:], optReplyMagic)
		be.PutUint32(h[8:], opt)
		be.PutUint32(h[12:], typ)
		be.PutUint32(h[16:], uint32(len(data)))
		_, err := c.Write(append(h, data...))
		return err
	}
	for {
		h, err := readFull(c, 16)
		if err != nil {
			return err
		}
		if be.Uint64(h) != ihaveopt {
			return errors.New("bad option magic")
		}
		opt, ln := be.Uint32(h[8:]), be.Uint32(h[12:])
		if ln > 0 {
			if _, err := readFull(c, int(ln)); err != nil {
				return err
			}
		}
		switch opt {
		case optExportName:
			b := make([]byte, 10)
			be.PutUint64(b, uint64(s.size))
			be.PutUint16(b[8:], transmissionFlags)
			if !noZeroes {
				b = append(b, make([]byte, 124)...)
			}
			_, err := c.Write(b)
			return err
		case optGo, optInfo:
			ex := make([]byte, 12)
			be.PutUint16(ex, infoExport)
			be.PutUint64(ex[2:], uint64(s.size))
			be.PutUint16(ex[10:], transmissionFlags)
			bs := make([]byte, 14)
			be.PutUint16(bs, infoBlockSize)
			be.PutUint32(bs[2:], 1)
			be.PutUint32(bs[6:], 4096)
			be.PutUint32(bs[10:], 32<<20)
			for _, d := range [][]byte{ex, bs} {
				if err := reply(opt, repInfo, d); err != nil {
					return err
				}
			}
			if err := reply(opt, repAck, nil); err != nil {
				return err
			}
			if opt == optGo {
				return nil
			}
		case optAbort:
			_ = reply(opt, repAck, nil)
			return errors.New("client aborted")
		case optList:
			name := []byte("disk")
			d := make([]byte, 4)
			be.PutUint32(d, uint32(len(name)))
			if err := reply(opt, repServer, append(d, name...)); err != nil {
				return err
			}
			if err := reply(opt, repAck, nil); err != nil {
				return err
			}
		default:
			if err := reply(opt, repErrUnsup, nil); err != nil {
				return err
			}
		}
	}
}

func (s *Server) serve(c net.Conn) {
	defer func() {
		c.Close()
		s.mu.Lock()
		s.clients--
		s.mu.Unlock()
	}()
	if s.handshake(c) != nil {
		return
	}
	be := binary.BigEndian
	for {
		h, err := readFull(c, 28)
		if err != nil || be.Uint32(h) != reqMagic {
			return
		}
		flags, typ, handle := be.Uint16(h[4:]), be.Uint16(h[6:]), be.Uint64(h[8:])
		off, ln := int64(be.Uint64(h[16:])), int64(be.Uint32(h[24:]))
		var payload []byte
		if typ == cmdWrite {
			if payload, err = readFull(c, int(ln)); err != nil {
				return
			}
		}
		var errno uint32
		var data []byte
		s.mu.Lock()
		if s.f == nil {
			s.mu.Unlock()
			return
		}
		if a := s.armed; a != nil && (typ == cmdWrite || typ == cmdWriteZeroes || typ == cmdTrim) {
			a.left--
			if a.left <= 0 && !a.fired {
				s.armed = nil
				a.fired = true
				a.done <- s.crashLocked(a.seed, a.p)
			}
		}
		fua := flags&cmdFlagFUA != 0
		switch {
		case s.off && typ != cmdDisc:
			errno = eIO
			s.stats.FailedWhileOff++
		case (typ == cmdRead || typ == cmdWrite || typ == cmdTrim || typ == cmdWriteZeroes) && off+ln > s.size:
			errno = eInval
			if typ == cmdWrite {
				errno = eNoSpc
			}
		case typ == cmdRead:
			data = s.read(off, ln)
			s.stats.Reads++
		case typ == cmdWrite:
			s.write(off, payload, fua)
			s.stats.Writes++
			s.stats.BytesWritten += ln
			if fua {
				s.stats.FUAWrites++
			}
		case typ == cmdWriteZeroes:
			s.write(off, make([]byte, ln), fua)
			s.stats.WriteZeroes++
		case typ == cmdTrim:
			// a trimmed range may read back as anything: model it as zeroes, volatile
			s.write(off, make([]byte, ln), false)
			s.stats.Trims++
		case typ == cmdFlush:
			s.flush()
			s.stats.Flushes++
		case typ == cmdDisc:
			s.mu.Unlock()
			return
		default:
			errno = eInval
		}
		s.mu.Unlock()
		r := make([]byte, 16, 16+len(data))
		be.PutUint32(r, simpleReplyMagc)
		be.PutUint32(r[4:], errno)
		be.PutUint64(r[8:], handle)
		if _, err := c.Write(append(r, data...)); err != nil {
			return
		}
	}
}
