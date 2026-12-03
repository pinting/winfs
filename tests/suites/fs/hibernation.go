// SPDX-License-Identifier: LGPL-2.1-or-later
// Copyright (C) 2026 Dénes Tornyi

package fs

import (
	"fmt"
	"os"
	"regexp"
	"sort"
	"strings"
	"time"

	"winvol.test/internal/harness"
	"winvol.test/internal/image"
	"winvol.test/internal/luks"
	"winvol.test/internal/vm"
)

func init() {
	harness.Register(harness.Test{ID: "F12", Name: "hibernation", Layer: harness.LayerFS, Run: hibernation, Reboots: true,
		Title: "hibernation fail-safes: no opens while fast startup is on; before hibernation (also fast startup's hybrid " +
			"shutdown) every volume is flushed, dismounted and its key wiped: not in memory when the machine is off, file " +
			"systems complete and clean on the disk; Windows resumes; the containers reopen intact; sleep where offered"})
}

const powerKey = `HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager\Power`

func setHiberboot(c *harness.Ctx, on bool) {
	v := 0
	if on {
		v = 1
	}
	c.MustPS(fmt.Sprintf("Set-ItemProperty -LiteralPath '%s' -Name HiberbootEnabled -Type DWord -Value %d", powerKey, v), 2*time.Minute)
}

var volStateRE = regexp.MustCompile(`volume \d+: (\w+)`)
var driveRE = regexp.MustCompile(`drive:\s+(\S)`)

// volumeStates maps drive letters to volume states in "winluks status".
func volumeStates(st string) map[string]string {
	res := map[string]string{}
	state := ""
	for _, l := range strings.Split(st, "\n") {
		l = strings.TrimSpace(l)
		if m := volStateRE.FindStringSubmatch(l); m != nil {
			state = m[1]
		}
		if m := driveRE.FindStringSubmatch(l); m != nil && state != "" {
			res[m[1]] = state
			state = ""
		}
	}
	return res
}

func hibernation(c *harness.Ctx) {
	before := strings.TrimSpace(c.PS(fmt.Sprintf("(Get-ItemProperty -LiteralPath '%s').HiberbootEnabled", powerKey), 0).Stdout) != "0"
	out := c.PS("powercfg /hibernate on 2>&1 | Out-String; powercfg /a 2>&1 | Out-String -Width 200", 5*time.Minute).Stdout
	avail := strings.SplitN(out, "not available", 2)[0]
	c.Expect(strings.Contains(avail, "Hibernate"), "the VM offers no hibernation (make start enables S4 in QEMU):\n%s", out)
	s3 := strings.Contains(avail, "Standby (S3)")
	if !s3 {
		// Windows' Basic Display Adapter (the VM's only display driver) disables S3
		c.Logf("S3 isn't available in this VM (Windows: disabled by the display driver); testing hibernation only")
	}
	c.Defer(func() {
		// hibernation off again (without it fast startup is off too), the setting as it was
		c.PS("powercfg /hibernate off", 5*time.Minute)
		setHiberboot(c, before)
	})
	hibernationRun(c, s3)
}

type hibState struct {
	c       *harness.Ctx
	vols    []*harness.Volume
	keys    map[string][]byte
	tree    image.Tree
	expect  image.Tree
	dumps   []string
	ramDump string
}

func (h *hibState) keysInMemory() (map[string][]luks.KeyFind, []string) {
	c := h.c
	c.Must(c.VM.DumpRAM(h.ramDump), "dumping the guest's memory")
	defer os.Remove(h.ramDump)
	found, ctx, err := luks.FindKeys(h.ramDump, h.keys)
	c.Must(err, "searching the memory dump")
	return found, ctx
}

func names(m map[string][]luks.KeyFind) []string {
	var n []string
	for k := range m {
		n = append(n, k)
	}
	sort.Strings(n)
	return n
}

func (h *hibState) mountAll() {
	for _, v := range h.vols {
		v.Mount()
	}
}

// loadAndFiles writes files just before a transition (nobody flushes them) and starts an
// fsx run on each volume while it happens: the closing has to flush the one and cut off the other.
func (h *hibState) loadAndFiles(tag string) []int {
	c := h.c
	text := "written just before " + tag
	var pids []int
	for _, v := range h.vols {
		c.CopyTree(v.Letter, tag)
		c.MustPS(fmt.Sprintf("[IO.File]::WriteAllText('%s', '%s')", v.Path(tag+".txt"), text), 0)
		out := c.Tool(fmt.Sprintf("f12_%s_out.txt", v.Letter))
		c.PS("Remove-Item "+out+" -ErrorAction SilentlyContinue", 0)
		pids = append(pids, c.Spawn(fmt.Sprintf("%s fsx %s %d 1000000 8388608 %s", c.Tool("fsx.exe"), v.Path("fsx_"+tag+".bin"), c.Seed,
			c.Tool(fmt.Sprintf("f12_%s_model.bin", v.Letter))), out))
	}
	time.Sleep(15 * time.Second)
	for _, p := range pids {
		c.Expect(c.G.Alive(p), "fsx ended before the power transition")
	}
	h.expect = image.Merge(h.expect, h.tree.Prefixed(tag), image.Files{tag + ".txt": []byte(text)}.Tree())
	return pids
}

// checkOff runs at the power-off: no key in memory, the file systems complete and clean on the disks.
func (h *hibState) checkOff(when string) func() error {
	return func() (err error) {
		defer func() {
			if r := recover(); r != nil {
				err = fmt.Errorf("%v", r)
			}
		}()
		c := h.c
		found, ctx := h.keysInMemory()
		if len(found) > 0 {
			return fmt.Errorf("volume keys are still in memory at the power-off after %s: %v\n%s", when, names(found), strings.Join(ctx, "\n"))
		}
		c.Logf("%s: no volume key in memory at the power-off", when)
		for _, v := range h.vols {
			v.HostVerify(h.expect, "fsx_", "System Volume Information")
		}
		c.Logf("%s: the file systems are clean and complete on the disks while the machine is off", when)
		return nil
	}
}

func (h *hibState) reopen() {
	c := h.c
	h.mountAll()
	for _, v := range h.vols {
		expectTree(c, v.Path(""), h.expect, v.Letter+": after reopening", "fsx_", "System Volume Information")
		c.ExpectChkdsk(v.Letter)
	}
}

func bootTime(c *harness.Ctx) string {
	return strings.TrimSpace(c.PS("(Get-CimInstance Win32_OperatingSystem).LastBootUpTime.ToString('o')", 0).Stdout)
}

func hibernationRun(c *harness.Ctx, s3 bool) {
	h := &hibState{c: c, keys: map[string][]byte{}, ramDump: c.Path("f12_ram.elf")}
	h.tree = c.PushTree()
	h.expect = image.Tree{}
	// an internal (NVMe) and a USB disk, both formatted by Windows
	setHiberboot(c, false)
	h.vols = []*harness.Volume{
		c.NewVolume(harness.VolumeSpec{ID: "f12n", Size: 256 * MiB, NVMe: true}),
		c.NewVolume(harness.VolumeSpec{ID: "f12u", Size: 160 * MiB, Format: luks.LUKS1("aes-xts-plain64", 512, "sha256")}),
	}
	for _, v := range h.vols {
		k, err := luks.VolumeKeyOf(v.Image, []byte(pw), "")
		c.Must(err, "reading the volume key of %s", v.Spec.ID)
		h.keys[v.Spec.ID] = k
	}
	h.dumps = c.Bugchecks()

	// 1. fast startup on (Windows' default) with hibernation available: opens are refused, by
	//    the CLI before it asks for the passphrase, and by the driver itself
	for _, v := range h.vols {
		v.Unmount()
	}
	setHiberboot(c, true)
	v0 := h.vols[0]
	rc, out := c.Winluks(fmt.Sprintf("open %s --letter %s", v0.Dev(), v0.Letter), vm.WinluksOpts{Passphrase: harness.Pass(pw)})
	c.Expect(rc == 5 && strings.Contains(out, "fast startup is on") && !strings.Contains(out, "Enter passphrase"),
		"open with fast startup on: exit code %d, expected 5 and the fast startup message:\n%s", rc, out)
	rc, out = c.Winluks(fmt.Sprintf("open %s --letter %s", v0.Dev(), v0.Letter),
		vm.WinluksOpts{Passphrase: harness.Pass(pw), Env: map[string]string{"WINLUKS_TEST_SKIP_POWER_CHECK": "1"}})
	c.Expect(rc == 5 && strings.Contains(out, "fast startup is on"), "the driver opened a container with fast startup on: exit code %d:\n%s", rc, out)
	c.ExpectNoneOpen("a volume is open after the refusals")
	found, ctx := h.keysInMemory()
	c.Expect(len(found) == 0, "the volume key of the refused open is still in memory: %v\n%s", names(found), strings.Join(ctx, "\n"))

	// 2. fast startup off: opens work; positive control: the search finds the keys of open volumes
	setHiberboot(c, false)
	h.mountAll()
	found, _ = h.keysInMemory()
	c.Expect(len(found) == len(h.keys), "the memory search doesn't find the keys of the open volumes (%v): it would prove nothing", names(found))
	c.Logf("volume keys found in memory while open: %v", names(found))

	afterResume := func(when, tBoot string, pids []int) {
		c.Expect(bootTime(c) == tBoot, "Windows booted afresh instead of resuming after %s", when)
		st := c.Status()
		c.Expect(strings.Contains(st, "no containers are open"), "volumes are open after %s:\n%s", when, st)
		c.Expect(strings.Contains(st, "closed before Windows went to sleep or hibernated"), "status doesn't say why the volumes closed:\n%s", st)
		_, logText := c.Winluks("log", vm.WinluksOpts{Timeout: 2 * time.Minute})
		c.Expect(strings.Contains(logText, "may write the hibernation file: closing 2 volume(s)"), "driver log:\n%s", logText)
		for _, p := range pids {
			c.G.Kill(p)
		}
		c.ExpectNoNewBugchecks(h.dumps)
	}

	// 3. hibernation (S4) under load
	tBoot := bootTime(c)
	pids := h.loadAndFiles("s4")
	_, err := c.VM.Hibernate(vm.Hibernation{AtPowerOff: h.checkOff("hibernation")})
	c.Expect(err == nil, "%v", err)
	afterResume("hibernation", tBoot, pids)
	h.reopen()
	c.Logf("S4: volumes closed before the hibernation file was written, data complete, Windows resumed, reopened intact")

	// 4. fast startup switched on while volumes are open: "shut down" is a hybrid shutdown (a
	//    hibernation of the kernel) and must close them the same way
	setHiberboot(c, true)
	pids = h.loadAndFiles("hybrid")
	_, err = c.VM.Hibernate(vm.Hibernation{Command: "shutdown.exe /s /hybrid /t 0", AtPowerOff: h.checkOff("a hybrid shutdown")})
	c.Expect(err == nil, "%v", err)
	// Kernel-Boot event 27: boot type 0 cold boot, 1 hybrid boot (fast startup). Windows decides
	// at boot whether it resumes the kernel; the closing was checked at the power-off above.
	out = c.PS("$e = Get-WinEvent -FilterHashtable @{LogName='System'; ProviderName='Microsoft-Windows-Kernel-Boot'; Id=27} "+
		"-MaxEvents 1; \"BOOTTYPE=$($e.Properties[0].Value)\"", 0).Stdout
	hybrid := strings.Contains(out, "BOOTTYPE=1")
	c.Logf("start after the hybrid shutdown: hybrid boot %v (%s)", hybrid, strings.TrimSpace(out))
	c.ExpectNoneOpen("volumes are open after the hybrid shutdown")
	if hybrid {
		_, logText := c.Winluks("log", vm.WinluksOpts{Timeout: 2 * time.Minute})
		c.Expect(strings.Count(logText, "may write the hibernation file: closing 2 volume(s)") >= 2,
			"the driver log doesn't show the volumes closed for the hybrid shutdown:\n%s", logText)
	}
	for _, p := range pids {
		c.G.Kill(p)
	}
	c.ExpectNoNewBugchecks(h.dumps)
	setHiberboot(c, false)
	for _, v := range h.vols {
		v.Rediscover()
	}
	h.reopen()
	c.Logf("hybrid shutdown: volumes closed first, data complete, reopened intact")

	// 4b. negative control: with hibernation off nothing can reach a hibernation file, so the
	//     driver leaves the volumes open over power transitions, and their keys are in memory at
	//     the power-off. That the search finds nothing after a hibernation is the closing's doing.
	c.MustPS("powercfg /hibernate off", 5*time.Minute)
	_, err = c.VM.Hibernate(vm.Hibernation{Command: "shutdown.exe /s /t 0", AtPowerOff: func() error {
		found, _ := h.keysInMemory()
		if len(found) != len(h.keys) {
			return fmt.Errorf("after an ordinary shutdown with open volumes the keys aren't in memory (%v): the power-off checks would prove nothing", names(found))
		}
		c.Logf("control: hibernation off, ordinary shutdown with open volumes: both keys are in memory at the power-off")
		return nil
	}})
	c.Expect(err == nil, "%v", err)
	c.ExpectNoneOpen("volumes are open after a restart")
	c.ExpectNoNewBugchecks(h.dumps)
	for _, v := range h.vols {
		v.Rediscover()
	}
	h.reopen()
	c.Logf("ordinary shutdown with open volumes: flushed, reopened intact")

	// 5. sleep (S3), where the machine offers it: with hibernation on the volumes close
	//    (hybrid sleep writes the hibernation file); with it off they stay open
	if s3 {
		c.MustPS("powercfg /hibernate on", 5*time.Minute)
		c.Must(c.VM.Suspend(20*time.Second), "sleeping")
		c.ExpectNoneOpen("volumes stayed open over a sleep with hibernation on")
		c.PS("powercfg /hibernate off", 5*time.Minute)
		h.reopen()
		c.Must(c.VM.Suspend(20*time.Second), "sleeping")
		st := volumeStates(c.Status())
		for _, v := range h.vols {
			c.Expect(st[v.Letter] == "active", "volumes closed over a sleep with hibernation off: %v", st)
		}
		c.Logf("S3: volumes closed with hibernation on, kept with it off")
	}

	for _, v := range h.vols {
		v.Unmount()
		v.Unplug()
		v.HostVerify(h.expect, "fsx_", "System Volume Information")
		v.Done()
	}
}
