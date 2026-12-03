// SPDX-License-Identifier: LGPL-2.1-or-later
// Copyright (C) 2026 Dénes Tornyi

// Package qmp is a client for QEMU's machine protocol (JSON lines on a Unix socket).
// QEMU serves one QMP client at a time on the socket, so each Call connects, runs its
// commands and disconnects.
package qmp

import (
	"bufio"
	"encoding/json"
	"fmt"
	"net"
	"strings"
	"time"
)

// Conn is one QMP session.
type Conn struct {
	c net.Conn
	r *bufio.Reader
}

// Args are a command's arguments.
type Args = map[string]any

// Error is an error QEMU returned for a command.
type Error struct {
	Command string
	Class   string
	Desc    string
}

func (e *Error) Error() string {
	return fmt.Sprintf("QMP %s failed: %s: %s", e.Command, e.Class, e.Desc)
}

// Dial connects and negotiates capabilities.
func Dial(path string) (*Conn, error) {
	c, err := net.DialTimeout("unix", path, 10*time.Second)
	if err != nil {
		return nil, err
	}
	q := &Conn{c: c, r: bufio.NewReaderSize(c, 1<<20)}
	_ = c.SetDeadline(time.Now().Add(60 * time.Second))
	if _, err := q.r.ReadBytes('\n'); err != nil { // greeting
		c.Close()
		return nil, err
	}
	if _, err := q.Cmd("qmp_capabilities", nil); err != nil {
		c.Close()
		return nil, err
	}
	return q, nil
}

// Close ends the session.
func (q *Conn) Close() error { return q.c.Close() }

// Cmd runs one command and returns its "return" value (raw JSON); events are skipped.
func (q *Conn) Cmd(name string, args Args) (json.RawMessage, error) {
	msg := map[string]any{"execute": name}
	if args != nil {
		msg["arguments"] = args
	}
	b, _ := json.Marshal(msg)
	// a QEMU that doesn't answer within this is hung (its main loop is blocked); dumping the
	// memory of a big guest takes a while
	limit := 2 * time.Minute
	if name == "dump-guest-memory" {
		limit = 15 * time.Minute
	}
	_ = q.c.SetDeadline(time.Now().Add(limit))
	if _, err := q.c.Write(append(b, '\n')); err != nil {
		return nil, err
	}
	for {
		line, err := q.r.ReadBytes('\n')
		if err != nil {
			return nil, fmt.Errorf("QMP %s: %w", name, err)
		}
		var resp struct {
			Event  string          `json:"event"`
			Return json.RawMessage `json:"return"`
			Error  *struct {
				Class string `json:"class"`
				Desc  string `json:"desc"`
			} `json:"error"`
		}
		if err := json.Unmarshal(line, &resp); err != nil {
			return nil, fmt.Errorf("QMP %s: bad reply %q", name, strings.TrimSpace(string(line)))
		}
		if resp.Event != "" {
			continue
		}
		if resp.Error != nil {
			return nil, &Error{Command: name, Class: resp.Error.Class, Desc: resp.Error.Desc}
		}
		return resp.Return, nil
	}
}

// Call connects, runs one command, decodes its result into out (may be nil) and disconnects.
func Call(path, name string, args Args, out any) error {
	q, err := Dial(path)
	if err != nil {
		return err
	}
	defer q.Close()
	r, err := q.Cmd(name, args)
	if err != nil {
		return err
	}
	if out != nil && len(r) > 0 {
		return json.Unmarshal(r, out)
	}
	return nil
}
