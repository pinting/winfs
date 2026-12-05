// SPDX-License-Identifier: LGPL-2.1-or-later
// Copyright (C) 2026 Dénes Tornyi

package harness

import (
	"fmt"
	"os"
	"strings"
	"time"

	"winvol.test/internal/image"
	"winvol.test/internal/luks"
	"winvol.test/internal/nbdcache"
	"winvol.test/internal/report"
)

// A Volume is a file system test's volume on the stack under test: a WinLUKS container
// (the file system on the decrypted volume) or a plain disk (the file system on an MBR
// partition). File system tests only use this, so they run on either stack unchanged.

// VolumeSpec describes a volume to make.
type VolumeSpec struct {
	ID         string      // test disk id (unique within the test)
	Size       int64       // the file system's size
	Format     luks.Format // WinLUKS stack: the container's format (zero value: luks.Default())
	DiskSector int         // the disk's logical sector size (default 512)
	NVMe       bool        // an NVMe disk (TRIM, internal-disk behaviour) instead of USB
	Removable  bool        // USB with the removable-media bit
	Cached     bool        // through a disk with a volatile write cache (power cut tests)
	HostMade   bool        // the file system is made on the host (Linux tools), not by Windows
	HostFiles  image.Files // files the host puts in (with HostMade)
	Label      string
	// Stack overrides the test's stack (differential tests make a plain baseline volume
	// next to the one under test).
	Stack Stack
}

// Volume is a mounted (or mountable) volume of the stack under test.
type Volume struct {
	c         *Ctx
	Spec      VolumeSpec
	Image     string           // the disk image on the host
	Container *luks.Container  // the WinLUKS stack's container
	Cache     *nbdcache.Server // with Spec.Cached
	Disk      int              // the guest's disk number
	Letter    string           // its drive letter
	Number    int              // the WinLUKS volume number (WinLUKS stack)
	Output    string           // what the last open printed (WinLUKS stack)
	Stack     Stack
	mounted   bool
}

// Encrypted reports whether the volume is a WinLUKS volume.
func (v *Volume) Encrypted() bool { return v.Stack.Encrypted() }

const plainPartStart = image.MiB // where plain disks' single partition starts

// NewVolume makes a volume of the file system under test on the stack under test, plugs
// it in and mounts it at a new drive letter.
func (c *Ctx) NewVolume(s VolumeSpec) *Volume {
	if c.FS == nil {
		c.Fatalf("NewVolume needs a file system under test")
	}
	if s.DiskSector == 0 {
		s.DiskSector = 512
	}
	if s.Format.Version == 0 {
		s.Format = luks.Default()
	}
	if s.Label == "" {
		s.Label = strings.ToUpper(s.ID)
	}
	if len(s.Label) > 11 {
		s.Label = s.Label[:11]
	}
	if s.Stack == "" {
		s.Stack = c.Stack
	}
	if c.FS.Caps().HostOnly {
		s.HostMade = true // Windows can't format it
	}
	v := &Volume{c: c, Spec: s, Letter: c.Letter(), Stack: s.Stack}
	name := c.Test.ID + "_" + s.ID
	if v.Encrypted() {
		if s.HostMade {
			v.Container = c.FSContainer(name, s.Format, s.Size, c.FS, s.HostFiles)
		} else {
			v.Container = c.Container(name, s.Format, s.Size, "")
		}
		c.ProtectHeader(v.Container)
		v.Image = v.Container.Path
	} else {
		v.Image = c.Path(name + "_plain.img")
		if s.HostMade {
			part := c.Path(name + "_part.img")
			c.Must(c.FS.Mkfs(part, s.Size, s.Label, s.DiskSector, s.HostFiles), "making %s on the host", c.FS.Windows())
			pt := c.FS.Caps().PartType
			if pt == 0 {
				pt = 0x07
			}
			_, err := image.MBRDisk(v.Image, []image.Part{{Source: part, Size: s.Size, MBR: pt}}, s.Size+2*plainPartStart, s.DiskSector)
			os.Remove(part)
			c.Must(err, "making the plain disk")
		} else {
			c.Must(image.Sparse(v.Image, s.Size+2*plainPartStart), "making the plain disk")
		}
	}
	if s.Cached {
		v.Cache = c.CacheDisk(s.ID, v.Image, max(s.Format.EncSector(), s.DiskSector))
	}
	v.Plug()
	if v.Encrypted() {
		v.Mount()
		if s.HostMade {
			c.Expect(strings.Contains(v.Output, c.FS.Windows()), "%s: the host-made %s isn't recognized: %s", s.ID, c.FS.Windows(), v.Output)
		} else {
			c.Format(v.Letter, s.Label)
		}
	} else if s.HostMade {
		v.Mount()
	} else {
		c.MustPS(fmt.Sprintf("Get-Disk -Number %d | Initialize-Disk -PartitionStyle MBR -PassThru | "+
			"New-Partition -UseMaximumSize -DriveLetter %s | Out-Null", v.Disk, v.Letter), 10*time.Minute)
		v.mounted = true
		c.Format(v.Letter, s.Label)
	}
	return v
}

func (v *Volume) ownVolumes() bool {
	return !v.Encrypted() && v.c.FS != nil && v.c.FS.Caps().OwnVolumes
}

func (v *Volume) diskOpts() DiskOpts {
	return DiskOpts{Sector: v.Spec.DiskSector, NVMe: v.Spec.NVMe, Removable: v.Spec.Removable, Cache: v.Cache}
}

// Plug attaches the volume's disk (again).
func (v *Volume) Plug() { v.Disk = v.c.Attach(v.Spec.ID, v.Image, v.diskOpts()) }

// Unplug detaches the volume's disk (a surprise removal if it is mounted).
func (v *Volume) Unplug() {
	v.c.Detach(v.Spec.ID)
	v.mounted = false
}

// Rediscover finds the disk again after the guest restarted.
func (v *Volume) Rediscover() {
	v.Disk = v.c.DiskNumber(v.Spec.ID)
	v.mounted = !v.Encrypted()
}

// Dev is the volume's device in winluks.exe's terms (WinLUKS stack).
func (v *Volume) Dev() string { return fmt.Sprintf("disk%d", v.Disk) }

// Mount makes the file system available at the volume's letter: opens the container, or
// brings the plain disk online.
func (v *Volume) Mount() {
	c := v.c
	if v.Encrypted() {
		o := c.Open(v.Dev(), Passphrase, "--letter "+v.Letter)
		v.Number, v.Output = o.Volume, o.Output
	} else if v.ownVolumes() {
		c.MustPS(fmt.Sprintf("Set-Disk -Number %d -IsOffline $false -ErrorAction SilentlyContinue", v.Disk), 5*time.Minute)
		c.OwnVolumeLetter(v.Disk, 1, v.Letter)
	} else {
		c.MustPS(fmt.Sprintf("Set-Disk -Number %[1]d -IsOffline $false -ErrorAction SilentlyContinue\n"+
			"$p = Get-Partition -DiskNumber %[1]d -PartitionNumber 1\n"+
			"if ($p.DriveLetter -ne '%[2]s') { $p | Set-Partition -NewDriveLetter %[2]s }\n"+
			"for ($i = 0; $i -lt 30 -and -not (Test-Path %[2]s:\\); $i++) { Start-Sleep 1 }\n"+
			"if (-not (Test-Path %[2]s:\\)) { throw 'no file system at %[2]s:' }", v.Disk, v.Letter), 5*time.Minute)
	}
	v.mounted = true
}

// Unmount closes the container, or takes the plain disk offline (both flush and dismount
// the file system).
func (v *Volume) Unmount() {
	c := v.c
	if v.Encrypted() {
		c.Close(v.Letter + ":")
	} else {
		if v.ownVolumes() {
			// the driver's volume isn't the partition's: Windows takes the partition away
			// without asking it, so it's dismounted (cleanly) first
			c.MustPS(fmt.Sprintf("fsutil volume dismount %s: | Out-Null; if ($LASTEXITCODE) { throw 'dismount failed' }", v.Letter), 5*time.Minute)
		}
		c.MustPS(fmt.Sprintf("Set-Disk -Number %d -IsOffline $true", v.Disk), 5*time.Minute)
		if v.ownVolumes() {
			// the driver tears its volume down when the partition goes away
			c.MustPS(fmt.Sprintf("for ($i = 0; $i -lt 60 -and (Test-Path %[1]s:\\); $i++) { Start-Sleep 1 }\n"+
				"if (Test-Path %[1]s:\\) { throw '%[1]s: is still there with its disk offline' }", v.Letter), 5*time.Minute)
		}
	}
	v.mounted = false
}

// Remount unmounts and mounts again (the file system is read from the disk afresh).
func (v *Volume) Remount() {
	v.Unmount()
	v.Mount()
}

// Path is a file on the volume.
func (v *Volume) Path(rel string) string { return v.Letter + `:\` + rel }

// Size is the file system's size.
func (v *Volume) Size() int64 {
	if v.Container != nil {
		return v.Container.PayloadSize
	}
	_, n, err := image.MBRPartition(v.Image, 1, v.Spec.DiskSector)
	v.c.Must(err, "reading the partition table")
	return n
}

// PlainImage writes the file system as the disk holds it (decrypted, or cut out of the
// plain disk) to a new image; the caller removes it.
func (v *Volume) PlainImage() string {
	c := v.c
	if v.Container != nil {
		return c.Decrypt(v.Container)
	}
	off, n, err := image.MBRPartition(v.Image, 1, v.Spec.DiskSector)
	c.Must(err, "reading the partition table")
	out := c.Path(c.Test.ID + "_" + v.Spec.ID + "_fs.img")
	c.Must(image.CopyRegion(v.Image, off, out, 0, n, true), "cutting out the file system")
	return out
}

// HostRead reads n bytes at off of the file system as the disk holds it (for volumes too
// big to copy).
func (v *Volume) HostRead(off, n int64) ([]byte, error) {
	if v.Container != nil {
		return v.Container.DecryptRegion(off, n, "", 0)
	}
	po, _, err := image.MBRPartition(v.Image, 1, v.Spec.DiskSector)
	if err != nil {
		return nil, err
	}
	return image.ReadAt(v.Image, po+off, n)
}

// HostCheck checks the file system on the host (it must be unmounted and unplugged, or at
// least flushed).
func (v *Volume) HostCheck() {
	img := v.PlainImage()
	defer os.Remove(img)
	v.c.HostCheckFS(img, v.Spec.ID)
}

// HostVerify checks the file system on the host and compares its files with expected
// (paths starting with one of ignore may be extra).
func (v *Volume) HostVerify(expected image.Tree, ignore ...string) {
	c := v.c
	img := v.PlainImage()
	defer os.Remove(img)
	c.HostCheckFS(img, v.Spec.ID)
	got := c.HostReadFS(img)
	p := image.Compare(expected, got, ignore...)
	c.Expect(len(p) == 0, "%s: the files the host reads differ: %s", v.Spec.ID, report.Head(strings.Join(p, "; "), 1500))
}

// Done checks the container's header (WinLUKS stack) and deletes the image.
func (v *Volume) Done() { v.c.DoneWith(v.Image) }
