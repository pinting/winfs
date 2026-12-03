// SPDX-License-Identifier: LGPL-2.1-or-later
// Copyright (C) 2026 Dénes Tornyi

package fs

import (
	"fmt"
	"strings"
	"time"

	"winvol.test/internal/harness"
	"winvol.test/internal/image"
	"winvol.test/internal/pattern"
	"winvol.test/internal/report"
	"winvol.test/internal/vm"
)

// The volume's lifecycle with a file system mounted on it: WinLUKS' own behaviour, so these
// tests have no plain-disk variant.

func init() {
	harness.Register(harness.Test{ID: "F3", Name: "close", Layer: harness.LayerFS, Run: closeSemantics,
		Title: "close semantics: refused while files are open, forced close under handles and writes (the file system " +
			"stays consistent), reopen, repeated cycles, forced close racing file creation"})
	harness.Register(harness.Test{ID: "F6", Name: "removal", Layer: harness.LayerFS, Run: removal,
		Title: "USB removal with a mounted file system: safe removal vetoed while a file is open, allowed when idle (Explorer " +
			"showing it, the file system clean afterwards); surprise removal with an open file; re-plug and reopen"})
	harness.Register(harness.Test{ID: "F11", Name: "explorer-close", Layer: harness.LayerFS, Run: explorerClose,
		Title: "desktop: closing while Explorer shows the drive, from a service and from the user's desktop (Explorer lets go " +
			"when the volume is locked)"})
	harness.Register(harness.Test{ID: "F10", Name: "pagefile", Layer: harness.LayerFS, Run: pagefile, Needs: pagingFiles, NeedsWhat: "paging files",
		Title: "a paging file on an unlocked volume is refused (its contents would outlive the key)"})
}

func closeSemantics(c *harness.Ctx) {
	files := image.Files{"keep.bin": pattern.Bytes(c.Seed, 5, 2*MiB+17)}
	hkeep := files.Tree()["keep.bin"]
	v := c.NewVolume(harness.VolumeSpec{ID: "f3", Size: 256 * MiB})
	putFiles(c, v, files)

	holder, err := c.G.HoldOpen(v.Path("held.txt"), 10*time.Minute)
	c.Must(err, "holding a file open")
	out := c.CloseRC(v.Letter+":", false, 4)
	c.Expect(strings.Contains(out, "in use"), "busy close message: %s", out)
	c.Expect(strings.Contains(c.Status(), "active"), "volume closed although busy")
	c.Expect(c.SHA(v.Path("keep.bin")) == hkeep, "file unreadable after a refused close")

	// a writer that keeps writing through an open handle
	wlog := c.Tool("f3_writer.log")
	writer, err := c.G.Spawn(fmt.Sprintf(`powershell -NoProfile -Command "$b = New-Object byte[] 65536; `+
		`$f = [IO.File]::Open('%s','OpenOrCreate','ReadWrite','ReadWrite'); `+
		`while ($true) { try { $f.Write($b, 0, $b.Length); $f.Flush($true); Add-Content %s ok } `+
		`catch { Add-Content %s ('ERR ' + $_.Exception.Message); break }; Start-Sleep -Milliseconds 50 }"`, v.Path("writer.bin"), wlog, wlog))
	c.Must(err, "starting the writer")
	time.Sleep(5 * time.Second)
	c.ForceClose(v.Letter + ":")
	time.Sleep(5 * time.Second)
	text := c.Text(wlog)
	c.Expect(strings.Contains(text, "ok") && strings.Contains(text, "ERR"), "the writer should have succeeded, then failed after the forced close:\n%s", report.Tail(text, 500))
	c.Expect(c.G.Alive(holder), "the process holding a file died (it should just have a dead handle)")
	c.G.Kill(holder)
	c.G.Kill(writer)

	v.Mount()
	c.ExpectChkdsk(v.Letter)
	c.Expect(c.SHA(v.Path("keep.bin")) == hkeep, "file damaged by the forced close")
	v.Unmount()

	// repeated open/write/close cycles
	for i := 0; i < 12; i++ {
		v.Mount()
		c.MustPS(fmt.Sprintf("Set-Content -LiteralPath %s -Value 'cycle %d' -NoNewline", v.Path(fmt.Sprintf("cycle_%d.txt", i)), i), 2*time.Minute)
		v.Unmount()
	}
	v.Mount()
	for i := 0; i < 12; i++ {
		got := strings.TrimSpace(c.Text(v.Path(fmt.Sprintf("cycle_%d.txt", i))))
		c.Expect(got == fmt.Sprintf("cycle %d", i), "cycle %d: content lost (%q)", i, got)
	}
	v.Unmount()

	// forced close racing a burst of file creation
	for r := 0; r < 4; r++ {
		v.Mount()
		burst := c.Spawn(fmt.Sprintf("%s fill %s %d", c.Tool("fsx.exe"), v.Path(fmt.Sprintf("fill%d", r)), c.Seed+uint64(r)), c.Tool("f3_fill.txt"))
		time.Sleep(time.Duration(3+r) * time.Second)
		c.ForceClose(v.Letter + ":")
		time.Sleep(3 * time.Second)
		c.G.Kill(burst)
		v.Mount()
		ok, out := c.Chkdsk(v.Letter)
		c.Expect(ok, "forced close during writes (round %d) left %s inconsistent:\n%s", r, c.FS.Windows(), report.Tail(out, 2000))
		c.Expect(c.SHA(v.Path("keep.bin")) == hkeep, "untouched file damaged by a forced close during writes")
		c.ForceClose(v.Letter + ":")
	}
	v.Unplug()
	v.HostCheck()
	v.Done()
}

func removal(c *harness.Ctx) {
	files := image.Files{"a.bin": pattern.Bytes(c.Seed, 11, 777777)}
	ha := files.Tree()["a.bin"]
	v := c.NewVolume(harness.VolumeSpec{ID: "f6", Size: 128 * MiB, Removable: true})
	putFiles(c, v, files)
	holder, err := c.G.HoldOpen(v.Path("held.txt"), 10*time.Minute)
	c.Must(err, "holding a file open")
	out := ejector(c, "f6")
	c.Expect(strings.Contains(out, "EJECT_VETOED"), "safe removal wasn't vetoed with an open file:\n%s", out)
	c.Expect(strings.Contains(c.Status(), "active"), "the volume went away although removal was vetoed")
	c.Expect(c.SHA(v.Path("a.bin")) == ha, "volume unusable after a vetoed removal")
	c.G.Kill(holder)
	time.Sleep(3 * time.Second)
	// an Explorer window on the drive doesn't count: it lets go on the disk's query-remove
	explorerOn(c, v.Letter, "f6")
	out = ejector(c, "f6")
	c.Expect(strings.Contains(out, "EJECT_OK"), "safe removal of an idle volume (Explorer showing it) failed:\n%s", out)
	time.Sleep(3 * time.Second)
	c.ExpectNoneOpen("the volume survived the safe removal")
	v.Unplug()
	v.HostCheck()

	// surprise removal of the mounted volume with an open file, then re-plug
	v.Plug()
	v.Mount()
	holder, err = c.G.HoldOpen(v.Path("held2.txt"), 10*time.Minute)
	c.Must(err, "holding a file open")
	v.Unplug()
	time.Sleep(10 * time.Second)
	c.ExpectNoneOpen("the mounted volume wasn't torn down after the surprise removal")
	c.G.Kill(holder)
	v.Plug()
	v.Mount()
	c.Expect(c.SHA(v.Path("a.bin")) == ha, "data damaged after the surprise removal and re-plug")
	v.Unmount()
	v.Unplug()
	v.Done()
}

func explorerClose(c *harness.Ctx) {
	v := c.NewVolume(harness.VolumeSpec{ID: "f11", Size: 64 * MiB})
	// from session 0 the remove-pending broadcast doesn't reach Explorer: only the file
	// system's lock notification (through our target device relation) can make it let go
	explorerOn(c, v.Letter, "service")
	rc, out := c.Winluks("close "+v.Letter+":", vm.WinluksOpts{})
	c.Expect(rc == 0, "closing from a service session with Explorer on the drive failed (exit code %d):\n%s", rc, out)
	held := explorerHandles(c, v.Letter)
	c.Expect(held <= 0, "Explorer still holds %d handle(s) on the closed drive", held)

	// from the user's desktop
	v.Mount()
	explorerOn(c, v.Letter, "desktop")
	outFile := c.Tool("f11_close.txt")
	rc, err := c.G.RunInteractive(fmt.Sprintf("%s close %s: > %s 2>&1", c.Tool("winluks.exe"), v.Letter, outFile), true, 5*time.Minute)
	c.Must(err, "closing from the desktop")
	c.Expect(rc == 0, "closing from the desktop with Explorer on the drive failed (exit code %d):\n%s", rc, c.Text(outFile))
	c.ExpectNoneOpen("the volume is still open")
	c.PS("Unregister-ScheduledTask -TaskName wlinteractive -Confirm:$false -ErrorAction SilentlyContinue", 0)
}

func pagefile(c *harness.Ctx) {
	v := c.NewVolume(harness.VolumeSpec{ID: "f10", Size: 128 * MiB})
	out := c.PS(fmt.Sprintf("& %s pagefile %s 64", c.Tool("fsx.exe"), v.Path("pagefile.sys")), 0).Stdout
	c.Expect(strings.Contains(out, "PAGEFILE_REFUSED"), "a paging file was created on the unlocked volume:\n%s", out)
	v.Unmount()
}
