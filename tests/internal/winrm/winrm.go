// SPDX-License-Identifier: LGPL-2.1-or-later
// Copyright (C) 2026 Dénes Tornyi

// Package winrm is a minimal WS-Management (WinRM) remote shell client: HTTP with basic
// authentication, unencrypted, as the test VM is set up (WinRM reachable only through
// QEMU's port forwarding on the loopback address). It runs one command per shell, feeds
// it stdin and collects its output and exit code.
package winrm

import (
	"bytes"
	"crypto/rand"
	"encoding/base64"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"
)

// Client talks to one WinRM endpoint as one user.
type Client struct {
	Endpoint string // http://127.0.0.1:5985/wsman
	User     string
	Password string
	http     *http.Client
}

// New returns a client for the endpoint.
func New(endpoint, user, password string) *Client {
	return &Client{Endpoint: endpoint, User: user, Password: password,
		http: &http.Client{Transport: &http.Transport{DisableKeepAlives: false, MaxIdleConnsPerHost: 4}}}
}

// Output of a finished command.
type Output struct {
	Stdout   []byte
	Stderr   []byte
	ExitCode int
}

// ErrTimeout is returned when a command doesn't finish in time (it is terminated).
var ErrTimeout = errors.New("winrm: command timed out")

const (
	nsSoap  = "http://www.w3.org/2003/05/soap-envelope"
	nsAddr  = "http://schemas.xmlsoap.org/ws/2004/08/addressing"
	nsWsman = "http://schemas.dmtf.org/wbem/wsman/1/wsman.xsd"
	nsShell = "http://schemas.microsoft.com/wbem/wsman/1/windows/shell"
	uriCmd  = "http://schemas.microsoft.com/wbem/wsman/1/windows/shell/cmd"

	actCreate  = "http://schemas.xmlsoap.org/ws/2004/09/transfer/Create"
	actDelete  = "http://schemas.xmlsoap.org/ws/2004/09/transfer/Delete"
	actCommand = nsShell + "/Command"
	actSend    = nsShell + "/Send"
	actReceive = nsShell + "/Receive"
	actSignal  = nsShell + "/Signal"

	stateDone       = nsShell + "/CommandState/Done"
	signalTerminate = nsShell + "/signal/terminate"

	// WinRM's fault code for "no output within OperationTimeout": just ask again
	codeOperationTimeout = "2150858793"

	receivePoll = 20 * time.Second
)

func uuid() string {
	var b [16]byte
	_, _ = rand.Read(b[:])
	b[6] = b[6]&0x0f | 0x40
	b[8] = b[8]&0x3f | 0x80
	return fmt.Sprintf("%x-%x-%x-%x-%x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:16])
}

func esc(s string) string {
	var b bytes.Buffer
	_ = xml.EscapeText(&b, []byte(s))
	return b.String()
}

// envelope builds a request; shellID and options may be empty.
func (c *Client) envelope(action, shellID string, timeout time.Duration, options map[string]string, body string) []byte {
	var b strings.Builder
	fmt.Fprintf(&b, `<env:Envelope xmlns:env="%s" xmlns:a="%s" xmlns:w="%s" xmlns:rsp="%s">`, nsSoap, nsAddr, nsWsman, nsShell)
	b.WriteString(`<env:Header>`)
	fmt.Fprintf(&b, `<a:To>%s</a:To>`, esc(c.Endpoint))
	b.WriteString(`<a:ReplyTo><a:Address env:mustUnderstand="true">http://schemas.xmlsoap.org/ws/2004/08/addressing/role/anonymous</a:Address></a:ReplyTo>`)
	b.WriteString(`<w:MaxEnvelopeSize env:mustUnderstand="true">1536000</w:MaxEnvelopeSize>`)
	fmt.Fprintf(&b, `<a:MessageID>uuid:%s</a:MessageID>`, uuid())
	b.WriteString(`<w:Locale xml:lang="en-US" env:mustUnderstand="false"/>`)
	fmt.Fprintf(&b, `<w:OperationTimeout>PT%dS</w:OperationTimeout>`, int(timeout.Seconds()))
	fmt.Fprintf(&b, `<w:ResourceURI env:mustUnderstand="true">%s</w:ResourceURI>`, uriCmd)
	fmt.Fprintf(&b, `<a:Action env:mustUnderstand="true">%s</a:Action>`, action)
	if shellID != "" {
		fmt.Fprintf(&b, `<w:SelectorSet><w:Selector Name="ShellId">%s</w:Selector></w:SelectorSet>`, esc(shellID))
	}
	if len(options) > 0 {
		b.WriteString(`<w:OptionSet>`)
		for k, v := range options {
			fmt.Fprintf(&b, `<w:Option Name="%s">%s</w:Option>`, k, esc(v))
		}
		b.WriteString(`</w:OptionSet>`)
	}
	b.WriteString(`</env:Header><env:Body>`)
	b.WriteString(body)
	b.WriteString(`</env:Body></env:Envelope>`)
	return []byte(b.String())
}

// fault is a SOAP fault returned by the service.
type fault struct {
	code, text string
}

func (f *fault) Error() string { return "winrm fault " + f.code + ": " + f.text }

// post sends an envelope; the reply body is returned, or a *fault, or a transport error.
func (c *Client) post(env []byte, wait time.Duration) ([]byte, error) {
	req, err := http.NewRequest("POST", c.Endpoint, bytes.NewReader(env))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/soap+xml;charset=UTF-8")
	req.SetBasicAuth(c.User, c.Password)
	cl := *c.http
	cl.Timeout = wait
	resp, err := cl.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode == http.StatusUnauthorized {
		return nil, fmt.Errorf("winrm: access denied for %s", c.User)
	}
	if resp.StatusCode != http.StatusOK {
		return nil, parseFault(body, resp.Status)
	}
	return body, nil
}

func parseFault(body []byte, status string) error {
	var f struct {
		Body struct {
			Fault struct {
				Reason struct {
					Text string `xml:"Text"`
				} `xml:"Reason"`
				Detail struct {
					WSManFault struct {
						Code    string `xml:"Code,attr"`
						Message string `xml:",innerxml"`
					} `xml:"WSManFault"`
				} `xml:"Detail"`
			} `xml:"Fault"`
		} `xml:"Body"`
	}
	if xml.Unmarshal(body, &f) != nil {
		return fmt.Errorf("winrm: HTTP %s: %s", status, string(body))
	}
	return &fault{code: f.Body.Fault.Detail.WSManFault.Code, text: strings.TrimSpace(f.Body.Fault.Reason.Text)}
}

func (c *Client) openShell(codepage int) (string, error) {
	body := `<rsp:Shell><rsp:InputStreams>stdin</rsp:InputStreams><rsp:OutputStreams>stdout stderr</rsp:OutputStreams></rsp:Shell>`
	opts := map[string]string{"WINRS_NOPROFILE": "FALSE", "WINRS_CODEPAGE": strconv.Itoa(codepage)}
	resp, err := c.post(c.envelope(actCreate, "", 60*time.Second, opts, body), 90*time.Second)
	if err != nil {
		return "", err
	}
	var r struct {
		Body struct {
			Shell struct {
				ShellID string `xml:"ShellId"`
			} `xml:"Shell"`
			ResourceCreated struct {
				Selectors []struct {
					Name  string `xml:"Name,attr"`
					Value string `xml:",chardata"`
				} `xml:"ReferenceParameters>SelectorSet>Selector"`
			} `xml:"ResourceCreated"`
		} `xml:"Body"`
	}
	if err := xml.Unmarshal(resp, &r); err != nil {
		return "", fmt.Errorf("winrm: create shell: %w", err)
	}
	if id := r.Body.Shell.ShellID; id != "" {
		return id, nil
	}
	for _, s := range r.Body.ResourceCreated.Selectors {
		if s.Name == "ShellId" {
			return s.Value, nil
		}
	}
	return "", fmt.Errorf("winrm: no shell id in %s", string(resp))
}

func (c *Client) closeShell(id string) {
	_, _ = c.post(c.envelope(actDelete, id, 60*time.Second, nil, ""), 90*time.Second)
}

func (c *Client) command(shell, command string, args []string) (string, error) {
	var b strings.Builder
	fmt.Fprintf(&b, `<rsp:CommandLine><rsp:Command>%s</rsp:Command>`, esc(command))
	for _, a := range args {
		fmt.Fprintf(&b, `<rsp:Arguments>%s</rsp:Arguments>`, esc(a))
	}
	b.WriteString(`</rsp:CommandLine>`)
	opts := map[string]string{"WINRS_CONSOLEMODE_STDIN": "TRUE", "WINRS_SKIP_CMD_SHELL": "FALSE"}
	resp, err := c.post(c.envelope(actCommand, shell, 60*time.Second, opts, b.String()), 90*time.Second)
	if err != nil {
		return "", err
	}
	var r struct {
		Body struct {
			CommandID string `xml:"CommandResponse>CommandId"`
		} `xml:"Body"`
	}
	if err := xml.Unmarshal(resp, &r); err != nil || r.Body.CommandID == "" {
		return "", fmt.Errorf("winrm: no command id in %s", string(resp))
	}
	return r.Body.CommandID, nil
}

// stdinChunk keeps each Send envelope well below WinRM's MaxEnvelopeSizekb (500 KB by default).
const stdinChunk = 128 << 10

// send writes data to the command's stdin, in chunks, and closes it.
func (c *Client) send(shell, cmd string, data []byte) error {
	for first := true; first || len(data) > 0; first = false {
		n := min(len(data), stdinChunk)
		end := ""
		if n == len(data) {
			end = ` End="true"`
		}
		body := fmt.Sprintf(`<rsp:Send><rsp:Stream Name="stdin" CommandId="%s"%s>%s</rsp:Stream></rsp:Send>`,
			cmd, end, base64.StdEncoding.EncodeToString(data[:n]))
		if _, err := c.post(c.envelope(actSend, shell, 60*time.Second, nil, body), 90*time.Second); err != nil {
			return err
		}
		data = data[n:]
	}
	return nil
}

func (c *Client) signal(shell, cmd string) {
	body := fmt.Sprintf(`<rsp:Signal CommandId="%s"><rsp:Code>%s</rsp:Code></rsp:Signal>`, cmd, signalTerminate)
	_, _ = c.post(c.envelope(actSignal, shell, 60*time.Second, nil, body), 90*time.Second)
}

// receive collects output until the command is done or the deadline passes.
func (c *Client) receive(shell, cmd string, deadline time.Time, out *Output) error {
	body := fmt.Sprintf(`<rsp:Receive><rsp:DesiredStream CommandId="%s">stdout stderr</rsp:DesiredStream></rsp:Receive>`, cmd)
	for {
		left := time.Until(deadline)
		if left <= 0 {
			return ErrTimeout
		}
		poll := min(receivePoll, left)
		if poll < time.Second {
			poll = time.Second
		}
		resp, err := c.post(c.envelope(actReceive, shell, poll, map[string]string{"WSMAN_CMDSHELL_OPTION_KEEPALIVE": "TRUE"}, body),
			poll+60*time.Second)
		var f *fault
		if errors.As(err, &f) && f.code == codeOperationTimeout {
			continue
		}
		if err != nil {
			return err
		}
		var r struct {
			Streams []struct {
				Name string `xml:"Name,attr"`
				Data string `xml:",chardata"`
			} `xml:"Body>ReceiveResponse>Stream"`
			State struct {
				State    string `xml:"State,attr"`
				ExitCode string `xml:"ExitCode"`
			} `xml:"Body>ReceiveResponse>CommandState"`
		}
		if err := xml.Unmarshal(resp, &r); err != nil {
			return fmt.Errorf("winrm: receive: %w", err)
		}
		for _, s := range r.Streams {
			d, err := base64.StdEncoding.DecodeString(strings.TrimSpace(s.Data))
			if err != nil {
				return fmt.Errorf("winrm: bad stream data: %w", err)
			}
			if s.Name == "stdout" {
				out.Stdout = append(out.Stdout, d...)
			} else {
				out.Stderr = append(out.Stderr, d...)
			}
		}
		if r.State.State == stateDone {
			out.ExitCode, _ = strconv.Atoi(strings.TrimSpace(r.State.ExitCode))
			return nil
		}
	}
}

// Run runs command with arguments in a new shell, sends stdin (closing it), and waits up to
// timeout for it to finish. On a timeout the command is terminated and ErrTimeout returned
// with the output so far.
func (c *Client) Run(command string, args []string, stdin []byte, timeout time.Duration) (Output, error) {
	var out Output
	deadline := time.Now().Add(timeout)
	shell, err := c.openShell(437)
	if err != nil {
		return out, err
	}
	defer c.closeShell(shell)
	cmd, err := c.command(shell, command, args)
	if err != nil {
		return out, err
	}
	if stdin != nil {
		if err := c.send(shell, cmd, stdin); err != nil {
			return out, err
		}
	}
	err = c.receive(shell, cmd, deadline, &out)
	if err != nil {
		c.signal(shell, cmd)
	}
	return out, err
}
