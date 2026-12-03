// SPDX-License-Identifier: LGPL-2.1-or-later
// Copyright (C) 2026 Dénes Tornyi

package luks

import (
	"crypto/rand"
	"encoding/json"
	"fmt"
	"os"
	"strconv"

	"winvol.test/internal/hostexec"
	"winvol.test/internal/image"
)

// DataOffset is where every container's payload starts (16 MiB, room for the LUKS2
// headers and key slots).
const DataOffset = 16 * image.MiB

var cs = []string{"cryptsetup", "--batch-mode", "--disable-locks"}

// Container is a LUKS container image whose header luksFormat wrote and whose payload
// cryptsetup encrypted.
type Container struct {
	Name        string
	Path        string
	Passphrase  []byte // or the key file content
	Format      Format
	PayloadSize int64
	DataOffset  int64
	UUID        string
	Sector      int    // encryption sector size as cryptsetup recorded it
	VolumeKey   []byte // known since we chose it
}

// TotalSize is the image size.
func (c *Container) TotalSize() int64 { return c.DataOffset + c.PayloadSize }

// IsLUKS1 tells the header version.
func (c *Container) IsLUKS1() bool { return c.Format.Version == 1 }

// Create makes the container; plain (a plaintext payload image, may be "") becomes its
// encrypted content, otherwise the payload stays unencrypted zeroes (as after luksFormat).
func Create(name, path string, pass []byte, f Format, payload int64, plain string) (*Container, error) {
	c := &Container{Name: name, Path: path, Passphrase: pass, Format: f, PayloadSize: payload, DataOffset: DataOffset}
	c.VolumeKey = make([]byte, f.KeyBits/8)
	_, _ = rand.Read(c.VolumeKey)
	vk := path + ".vk"
	if err := os.WriteFile(vk, c.VolumeKey, 0o600); err != nil {
		return nil, err
	}
	defer os.Remove(vk)
	if err := image.Sparse(path, c.TotalSize()); err != nil {
		return nil, err
	}
	off := []string{"--offset", strconv.FormatInt(c.DataOffset/512, 10)}
	if c.IsLUKS1() {
		off = []string{"--align-payload", strconv.FormatInt(c.DataOffset/512, 10)}
	}
	args := append(append(append(append([]string{}, cs...), "luksFormat", "--key-file", "-", "--volume-key-file", vk), off...), f.Args()...)
	if _, err := hostexec.Must(pass, append(args, path)...); err != nil {
		return nil, err
	}
	if c.IsLUKS1() {
		c.Sector = 512
	} else {
		seg, err := segment0(path)
		if err != nil {
			return nil, err
		}
		if seg.offset != c.DataOffset {
			return nil, fmt.Errorf("%s: payload at %d, wanted %d", path, seg.offset, c.DataOffset)
		}
		c.Sector = seg.sector
	}
	hdr, err := image.ReadAt(path, 0, 208)
	if err != nil {
		return nil, err
	}
	c.UUID = string(hdr[168:204])
	if plain != "" {
		if err := c.encryptPayload(plain, vk); err != nil {
			return nil, err
		}
	}
	return c, nil
}

type segInfo struct {
	offset  int64
	sector  int
	ivTweak int64
}

func segment0(path string, extra ...string) (segInfo, error) {
	r, err := hostexec.Must(nil, append(append([]string{"cryptsetup", "luksDump", "--dump-json-metadata"}, extra...), path)...)
	if err != nil {
		return segInfo{}, err
	}
	var md struct {
		Segments map[string]struct {
			Offset     string `json:"offset"`
			SectorSize int    `json:"sector_size"`
			IVTweak    string `json:"iv_tweak"`
		} `json:"segments"`
	}
	if err := json.Unmarshal(r.Stdout, &md); err != nil {
		return segInfo{}, fmt.Errorf("luksDump JSON: %w", err)
	}
	s, ok := md.Segments["0"]
	if !ok {
		return segInfo{}, fmt.Errorf("%s: no segment 0", path)
	}
	o, _ := strconv.ParseInt(s.Offset, 10, 64)
	t, _ := strconv.ParseInt(s.IVTweak, 10, 64)
	return segInfo{offset: o, sector: s.SectorSize, ivTweak: t}, nil
}

// encryptPayload has cryptsetup encrypt a scratch copy of the plaintext with the same volume
// key, then moves only the ciphertext into the container.
func (c *Container) encryptPayload(plain, vk string) error {
	scratch := c.Path + ".scratch"
	defer os.Remove(scratch)
	if err := image.CopyRegion(plain, 0, scratch, 0, c.PayloadSize, true); err != nil {
		return err
	}
	if err := os.Truncate(scratch, c.PayloadSize+2*DataOffset); err != nil {
		return err
	}
	args := append(append([]string{}, cs...), "--force-offline-reencrypt", "reencrypt", "--encrypt", "--type", "luks2",
		"--cipher", c.Format.Cipher, "--key-size", strconv.Itoa(c.Format.KeyBits), "--sector-size", strconv.Itoa(c.Sector),
		"--volume-key-file", vk, "--pbkdf", "pbkdf2", "--pbkdf-force-iterations", "1000",
		"--reduce-device-size", strconv.FormatInt(2*DataOffset/512, 10)+"s", "--key-file", "-", scratch)
	if _, err := hostexec.Must([]byte("scratch"), args...); err != nil {
		return err
	}
	seg, err := segment0(scratch)
	if err != nil {
		return err
	}
	if seg.offset != DataOffset || seg.ivTweak != 0 {
		return fmt.Errorf("scratch encryption: unexpected segment %+v", seg)
	}
	return image.CopyRegion(scratch, DataOffset, c.Path, c.DataOffset, c.PayloadSize, false)
}

// HeaderHash hashes the header area (everything before the payload) of the container as
// it sits in disk at base.
func (c *Container) HeaderHash(disk string, base int64) (string, error) {
	if disk == "" {
		disk = c.Path
	}
	return image.RegionSHA256(disk, base, c.DataOffset)
}

// DecryptTo decrypts the payload with cryptsetup (offline reencrypt --decrypt) into plain;
// disk/base: where the container sits ("" and 0: its own image).
func (c *Container) DecryptTo(plain, disk string, base int64) error {
	if disk == "" {
		disk = c.Path
	}
	tmp, hdr := plain+".container", plain+".hdr"
	_ = os.Remove(tmp)
	_ = os.Remove(hdr)
	defer os.Remove(tmp)
	defer os.Remove(hdr)
	if err := image.CopyRegion(disk, base, tmp, 0, c.TotalSize(), true); err != nil {
		return err
	}
	if c.IsLUKS1() { // offline LUKS1 reencryption needs a loop device: convert (metadata only)
		if _, err := hostexec.Must(nil, append(append([]string{}, cs...), "convert", "--type", "luks2", tmp)...); err != nil {
			return err
		}
	}
	args := append(append([]string{}, cs...), "--force-offline-reencrypt", "reencrypt", "--decrypt", "--header", hdr, "--key-file", "-", tmp)
	if _, err := hostexec.Must(c.Passphrase, args...); err != nil {
		return err
	}
	// cryptsetup moves the plaintext to the start of the device
	return image.CopyRegion(tmp, 0, plain, 0, c.PayloadSize, true)
}

// AddKey adds a key slot: newKey (a file) unlocks it; extra: luksAddKey arguments.
func (c *Container) AddKey(newKeyFile string, extra ...string) error {
	args := append(append(append([]string{}, cs...), "luksAddKey", "--key-file", "-"), extra...)
	_, err := hostexec.Must(c.Passphrase, append(args, c.Path, newKeyFile)...)
	return err
}

// HeaderBackup writes the header to a file (a detached header).
func (c *Container) HeaderBackup(file string) error {
	_ = os.Remove(file)
	_, err := hostexec.Must(nil, append(append([]string{}, cs...), "luksHeaderBackup", c.Path, "--header-backup-file", file)...)
	return err
}

// Dump is cryptsetup's luksDump of the container.
func (c *Container) Dump() (string, error) {
	r, err := hostexec.Must(nil, "cryptsetup", "luksDump", c.Path)
	return string(r.Stdout), err
}

// Cryptsetup runs cryptsetup with the suite's defaults on the container, the passphrase on stdin.
func Cryptsetup(stdin []byte, args ...string) error {
	_, err := hostexec.Must(stdin, append(append([]string{}, cs...), args...)...)
	return err
}
